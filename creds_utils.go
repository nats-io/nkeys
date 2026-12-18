package nkeys

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Block is the label of a decorated block, such as "USER NKEY SEED" in
// "-----BEGIN USER NKEY SEED-----". A Block matches every label that ends in
// its words, so BlockSeed matches any seed block and BlockUserSeed only user
// seed blocks. A label that ends in JWT holds a JWT and one that ends in
// NKEY SEED holds a seed; for those, the value must have that shape. Any
// other string can be used as a Block; its value must be a single token of
// letters, digits and the characters _ - . and =.
//
// Shapes are checked without decoding: a seed's role is checked against the
// label, but a JWT's claim type isn't, so BlockUserJWT finds an account JWT
// in undecorated input. Decoding the value checks it.
type Block string

const (
	BlockJWT         Block = "JWT"
	BlockOperatorJWT Block = "NATS OPERATOR JWT"
	BlockAccountJWT  Block = "NATS ACCOUNT JWT"
	BlockUserJWT     Block = "NATS USER JWT"

	BlockSeed         Block = "NKEY SEED"
	BlockOperatorSeed Block = "OPERATOR NKEY SEED"
	BlockAccountSeed  Block = "ACCOUNT NKEY SEED"
	BlockUserSeed     Block = "USER NKEY SEED"
	BlockServerSeed   Block = "SERVER NKEY SEED"
	BlockClusterSeed  Block = "CLUSTER NKEY SEED"
	BlockCurveSeed    Block = "CURVE NKEY SEED"
)

// MaxDecoratedSize is the largest input FindBlock accepts: a JWT of the
// largest size the jwt library accepts (1MB) with a seed and its banner.
const MaxDecoratedSize = 1024*1024 + 4096

// blockRE matches a decorated block, capturing the BEGIN label, the value
// and the END label. Any whitespace is allowed around the value and the
// BEGIN/END lines (indentation, trailing spaces, CRLF, blank lines, no final
// newline). Labels have no dashes, so a match never spans two blocks.
var blockRE = regexp.MustCompile(`-{3,}[ \t]*(?i:BEGIN)[ \t]+([^\r\n-]+?)[ \t]*-{3,}\s+([\w\-.=]+)\s+-{3,}[ \t]*(?i:END)[ \t]+([^\r\n-]+?)[ \t]*-{3,}`)

// seedRoles are the roles a seed can have. A seed label names its role as
// PrefixByte.String does, such as USER.
var seedRoles = []PrefixByte{PrefixByteOperator, PrefixByteAccount, PrefixByteUser, PrefixByteServer, PrefixByteCluster, PrefixByteCurve}

// seedLetter returns the second letter of a seed of role p: the base32
// letter of p's top five bits.
func seedLetter(p PrefixByte) byte {
	return "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[p>>3]
}

// isSeedRole reports whether c, the second letter of a seed, is that of a
// seed role, and of the role named, when named is a role.
func isSeedRole(c byte, named string) bool {
	ok := false
	for _, p := range seedRoles {
		if named == strings.ToUpper(p.String()) {
			return c == seedLetter(p)
		}
		ok = ok || c == seedLetter(p)
	}
	return ok
}

var (
	jwtWords  = []string{"JWT"}
	seedWords = []string{"NKEY", "SEED"}
)

// words returns the words of a label, upper case.
func words(label string) []string {
	return strings.Fields(strings.ToUpper(label))
}

// endsWith reports whether label ends in the words of suffix.
func endsWith(label, suffix []string) bool {
	return len(suffix) > 0 && len(suffix) <= len(label) && slices.Equal(label[len(label)-len(suffix):], suffix)
}

// isValue reports whether v is made of the characters a block value has.
func isValue(v []byte) bool {
	for _, c := range v {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' && c != '=' {
			return false
		}
	}
	return len(v) > 0
}

// validValue reports whether v has the shape label calls for: a JWT for a
// label ending in JWT, a seed of the role it names, if any, for one ending
// in NKEY SEED. It doesn't decode v.
func validValue(label []string, v []byte) bool {
	switch {
	case endsWith(label, jwtWords):
		return bytes.HasPrefix(v, []byte("eyJ")) && bytes.Count(v, []byte(".")) == 2 && isValue(v)
	case endsWith(label, seedWords):
		if len(v) < 2 || len(v) > maxEncodedSeedLen || v[0] != 'S' {
			return false
		}
		named := ""
		if len(label) > len(seedWords) {
			named = label[len(label)-len(seedWords)-1]
		}
		if !isSeedRole(v[1], named) {
			return false
		}
		// check we are base 32
		for _, c := range v {
			if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
				return false
			}
		}
		return true
	}
	return isValue(v)
}

// FindBlock returns the value of the first block in contents labeled b, or,
// when contents isn't decorated, its first line with the value's shape, such
// as a seed file with comments.
// Either way the value must have the shape b calls for, so a seed is never
// returned for a JWT. The value isn't decoded: FromSeed or a JWT decoder do
// that. It aliases contents, so wipe contents when done with it.
//
// It returns ErrNoBlockFound when no block is labeled b, ErrInvalidBlock
// when the value doesn't have the shape b calls for, and ErrBlockTooLarge
// when contents is larger than MaxDecoratedSize.
func FindBlock(contents []byte, b Block) ([]byte, error) {
	if len(contents) > MaxDecoratedSize {
		return nil, ErrBlockTooLarge
	}
	want := words(string(b))
	if len(want) == 0 {
		return nil, ErrInvalidBlock
	}
	decorated := false
	for rest := contents; ; {
		m := blockRE.FindSubmatchIndex(rest)
		if m == nil {
			break
		}
		decorated = true
		begin := words(string(rest[m[2]:m[3]]))
		if endsWith(begin, want) && slices.Equal(begin, words(string(rest[m[6]:m[7]]))) {
			v := rest[m[4]:m[5]]
			if !validValue(begin, v) {
				return nil, ErrInvalidBlock
			}
			return v, nil
		}
		rest = rest[m[1]:]
	}
	if decorated {
		return nil, ErrNoBlockFound
	}
	for rest := contents; len(rest) > 0; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		if v := bytes.TrimSpace(line); validValue(want, v) {
			return v, nil
		}
	}
	return nil, ErrNoBlockFound
}

// blockDashes frame the BEGIN and END lines of a block: five hyphens on
// each side of both lines, as in PEM (RFC 7468). FindBlock reads three or
// more, so blocks written with six hyphens on the END line still read.
const blockDashes = "-----"

// DecorateBlock returns value in a block labeled b, which FindBlock reads:
//
//	-----BEGIN <b>-----
//	<value>
//	-----END <b>-----
//
// It returns ErrInvalidBlock when b isn't words of letters, digits and
// underscores, or value doesn't have the shape b calls for, and
// ErrBlockTooLarge when the block would be larger than MaxDecoratedSize.
func DecorateBlock(b Block, value []byte) ([]byte, error) {
	label := words(string(b))
	if len(label) == 0 {
		return nil, ErrInvalidBlock
	}
	for _, w := range label {
		for _, c := range w {
			if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
				return nil, ErrInvalidBlock
			}
		}
	}
	if !validValue(label, value) {
		return nil, ErrInvalidBlock
	}
	l := strings.Join(label, " ")
	n := 4*len(blockDashes) + len("BEGIN \n\nEND \n") + 2*len(l) + len(value)
	if n > MaxDecoratedSize {
		return nil, ErrBlockTooLarge
	}
	// sized exactly, so the value, which may be a seed, is never copied twice
	out := make([]byte, 0, n)
	out = append(out, blockDashes+"BEGIN "...)
	out = append(out, l...)
	out = append(out, blockDashes+"\n"...)
	out = append(out, value...)
	out = append(out, "\n"+blockDashes+"END "...)
	out = append(out, l...)
	out = append(out, blockDashes+"\n"...)
	return out, nil
}

// ParseDecoratedJWT takes a creds file, decorated or not, and returns the JWT,
// or ErrNoJWTFound, wrapping FindBlock's error when it has a reason.
//
// Deprecated: use FindBlock with BlockJWT.
func ParseDecoratedJWT(contents []byte) (string, error) {
	v, err := FindBlock(contents, BlockJWT)
	if err == ErrNoBlockFound {
		return "", ErrNoJWTFound
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoJWTFound, err)
	}
	return string(v), nil
}

// ParseDecoratedNKey takes a creds or seed file, decorated or not, finds the
// seed and creates a key pair from it. Only operator, account and user seeds
// are accepted.
//
// Deprecated: use FindBlock with BlockSeed and FromSeed.
func ParseDecoratedNKey(contents []byte) (KeyPair, error) {
	seed, err := FindBlock(contents, BlockSeed)
	if err == ErrNoBlockFound {
		return nil, ErrNoSeedFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidNkeySeed, err)
	}
	kp, err := FromSeed(seed)
	if err != nil {
		return nil, err
	}
	switch role(kp) {
	case PrefixByteOperator, PrefixByteAccount, PrefixByteUser:
		return kp, nil
	}
	kp.Wipe()
	return nil, ErrInvalidNkeySeed
}

// ParseDecoratedUserNKey takes a creds file, decorated or not, finds the seed
// and creates a key pair from it. Creds hold user seeds, so any other kind of
// seed returns ErrInvalidUserSeed.
//
// Deprecated: use FindBlock with BlockSeed and FromSeed, and check the
// key is a user key.
func ParseDecoratedUserNKey(contents []byte) (KeyPair, error) {
	nk, err := ParseDecoratedNKey(contents)
	if err != nil {
		return nil, err
	}
	if role(nk) != PrefixByteUser {
		nk.Wipe()
		return nil, ErrInvalidUserSeed
	}
	return nk, nil
}

// role returns the role of a key pair made by FromSeed.
func role(k KeyPair) PrefixByte {
	switch p := k.(type) {
	case *kp:
		return p.prefix
	case *ckp:
		return PrefixByteCurve
	}
	return PrefixByteUnknown
}
