package nkeys

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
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

// markerRE matches a BEGIN or END line, capturing which it is and its
// label. Like PEM readers, it allows only ASCII: spaces and tabs between
// words, and labels of letters, digits and underscores. Any whitespace is
// allowed around the lines (indentation, trailing spaces, CRLF, blank lines,
// no final newline).
var markerRE = regexp.MustCompile(`-{3,}[ \t]*(?i:(BEGIN|END))[ \t]+([A-Za-z0-9_]+(?:[ \t]+[A-Za-z0-9_]+)*)[ \t]*-{3,}`)

// brokenMarkerRE matches a line that starts like a BEGIN or END line,
// including one markerRE doesn't match, such as one with a non-breaking
// space, so a file with armor that isn't well formed isn't read as
// undecorated.
var brokenMarkerRE = regexp.MustCompile(`(?im)^[^\w\r\n-]*-{3,}[^\w\r\n-]*(?:BEGIN|END)`)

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

// isValueChar reports whether r is a character a block value has.
func isValueChar(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == '='
}

// isBase32 reports whether r is a character of an encoded seed.
func isBase32(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7')
}

// isValue reports whether v is made of the characters a block value has.
func isValue(v []byte) bool {
	return len(v) > 0 && bytes.IndexFunc(v, func(r rune) bool { return !isValueChar(r) }) < 0
}

// seedRole returns the role a seed label names, such as USER for USER NKEY
// SEED, or "".
func seedRole(label []string) string {
	if len(label) > len(seedWords) {
		return label[len(label)-len(seedWords)-1]
	}
	return ""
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
		return isSeedRole(v[1], seedRole(label)) && bytes.IndexFunc(v, func(r rune) bool { return !isBase32(r) }) < 0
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
// Blocks are read as Go's encoding/pem reads them, with the leniency RFC
// 7468 allows: an END line closes the last BEGIN line before it, whatever
// its label, and anything else, such as a BEGIN with no END or a block whose
// value doesn't have the shape its label calls for, is skipped. Unlike RFC
// 7468, BEGIN and END lines may have three or more hyphens, as files
// written before have six on the END line, and labels may be in any case.
// The first block labeled b whose value has the right shape is returned. A file with any armor, even armor that isn't
// well formed, is never read as undecorated.
//
// It returns ErrNoBlockFound when no block is labeled b, ErrInvalidBlock
// when a block labeled b was seen but none was whole with a value of the
// right shape, and ErrBlockTooLarge when contents is larger than
// MaxDecoratedSize. When it can say where the problem is, the error wraps
// ErrInvalidBlock or ErrNoBlockFound with the line and column, and why, but
// never with any of contents; compare errors with errors.Is.
func FindBlock(contents []byte, b Block) ([]byte, error) {
	if len(contents) > MaxDecoratedSize {
		return nil, ErrBlockTooLarge
	}
	want := words(string(b))
	if len(want) == 0 {
		return nil, ErrInvalidBlock
	}
	// the first problem with a block labeled b is kept to report where it is
	markers := markerRE.FindAllSubmatchIndex(contents, -1)
	var begin []int
	var bl []string
	var invalid error
	fail := func(i int, reason string) {
		if invalid == nil {
			invalid = blockError(ErrInvalidBlock, contents, i, reason)
		}
	}
	unclosed := func() {
		if begin != nil && endsWith(bl, want) {
			fail(begin[0], strings.Join(bl, " ")+" has no matching END")
		}
	}
	for _, m := range markers {
		if bytes.EqualFold(contents[m[2]:m[3]], []byte("BEGIN")) {
			unclosed()
			begin, bl = m, words(string(contents[m[4]:m[5]]))
			continue
		}
		if begin == nil {
			// an END with no BEGIN
			continue
		}
		v := contents[begin[1]:m[0]]
		lead := bytes.TrimLeft(v, " \t\r\n")
		start := begin[1] + len(v) - len(lead)
		v = bytes.TrimRight(lead, " \t\r\n")
		begin = nil
		if !endsWith(bl, want) {
			continue
		}
		if validValue(bl, v) {
			return v, nil
		}
		at, reason := valueProblem(bl, v)
		fail(start+at, reason)
	}
	unclosed()
	if invalid != nil {
		return nil, invalid
	}
	// armor that isn't well formed, such as a BEGIN line with a non-breaking
	// space, is never read as a block, and the file isn't read as undecorated
	if i, reason := brokenArmor(contents, markers); i >= 0 {
		return nil, blockError(ErrNoBlockFound, contents, i, reason)
	}
	if len(markers) > 0 {
		return nil, ErrNoBlockFound
	}
	if v := firstLine(contents, func(l []byte) bool { return validValue(want, l) }); v != nil {
		return v, nil
	}
	return nil, ErrNoBlockFound
}

// firstLine returns the first line of contents, trimmed, that match accepts,
// or nil.
func firstLine(contents []byte, match func([]byte) bool) []byte {
	for rest := contents; len(rest) > 0; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		if l := bytes.TrimSpace(line); match(l) {
			return l
		}
	}
	return nil
}

// blockDashes frame the BEGIN and END lines of a block: five hyphens on
// each side of both lines, as in PEM (RFC 7468). FindBlock reads three or
// more, so blocks written with six hyphens on the END line still read.
const blockDashes = "-----"

// legacyRE is how releases before FindBlock found values: any token on its
// own line between two lines starting and ending with hyphens, whatever
// they say.
var legacyRE = regexp.MustCompile(`\s*(?:(?:[-]{3,}.*[-]{3,}\r?\n)([\w\-.=]+)(?:\r?\n[-]{3,}.*[-]{3,}(\r?\n|\z)))`)

// FindBlockNonStrict is FindBlock that also reads what releases before
// FindBlock read: when FindBlock can't read contents, the value is picked as
// those releases did, ignoring labels and broken armor such as a BEGIN line
// with a non-breaking space or a missing END line. A JWT is the first token
// on its own line between lines of hyphens, and a seed the second such token
// or the first line that starts like a seed. Unlike those releases, the
// value picked must have the shape b calls for, so a seed is never returned
// for a JWT; otherwise it returns FindBlock's error.
//
// Use FindBlock to read only well formed armor, and FindBlockNonStrict where
// a file that worked before must keep working.
func FindBlockNonStrict(contents []byte, b Block) ([]byte, error) {
	v, err := FindBlock(contents, b)
	if err == nil || errors.Is(err, ErrBlockTooLarge) {
		return v, err
	}
	want := words(string(b))
	var c []byte
	items := legacyRE.FindAllSubmatch(contents, -1)
	switch {
	case endsWith(want, jwtWords):
		if len(items) > 0 {
			c = items[0][1]
		}
	case endsWith(want, seedWords):
		if len(items) > 1 {
			c = items[1][1]
			break
		}
		c = firstLine(contents, func(l []byte) bool { return len(l) > 1 && l[0] == 'S' && isSeedRole(l[1], "") })
	}
	if c == nil || !validValue(want, c) {
		return nil, err
	}
	return c, nil
}

// blockError wraps err with the line and column, counted from 1 in
// characters, of byte offset i in contents, and why. It never includes
// contents, which may hold a seed.
func blockError(err error, contents []byte, i int, reason string) error {
	line := bytes.Count(contents[:i], []byte("\n")) + 1
	col := utf8.RuneCount(contents[bytes.LastIndexByte(contents[:i], '\n')+1:i]) + 1
	return fmt.Errorf("%w: line %d, col %d: %s", err, line, col, reason)
}

// describe names character r without giving away a character of a value:
// only white space, control and non-ASCII characters, which no value has,
// are named.
func describe(r rune) string {
	if r < 0x21 || r > 0x7e {
		return fmt.Sprintf("unexpected %U %q", r, r)
	}
	return "unexpected character"
}

// valueProblem returns the offset in v of its first character that a value
// labeled label can't have, or 0, and why v isn't a value of that shape.
func valueProblem(label []string, v []byte) (int, string) {
	kind, ok := "value", isValueChar
	switch {
	case endsWith(label, jwtWords):
		kind = "a JWT"
	case endsWith(label, seedWords):
		kind, ok = "a seed", isBase32
		if r := seedRole(label); r != "" {
			kind = "a " + strings.ToLower(r) + " seed"
		}
	}
	if len(v) == 0 {
		return 0, "block has no value"
	}
	if i := bytes.IndexFunc(v, func(r rune) bool { return !ok(r) }); i >= 0 {
		r, _ := utf8.DecodeRune(v[i:])
		return i, describe(r) + " in " + kind
	}
	return 0, "value isn't " + kind
}

// brokenArmor returns the offset of the first line that starts like a BEGIN
// or END line but isn't one markerRE matched, at its first character armor
// can't have when there is one, and why; or -1.
func brokenArmor(contents []byte, markers [][]int) (int, string) {
	for _, m := range brokenMarkerRE.FindAllIndex(contents, -1) {
		i := m[0] + bytes.IndexByte(contents[m[0]:m[1]], '-')
		if slices.ContainsFunc(markers, func(k []int) bool { return k[0] == i }) {
			continue
		}
		line := contents[i:]
		if n := bytes.IndexAny(line, "\r\n"); n >= 0 {
			line = line[:n]
		}
		if j := bytes.IndexFunc(line, func(r rune) bool { return r != ' ' && r != '\t' && !isValueChar(r) }); j >= 0 {
			r, _ := utf8.DecodeRune(line[j:])
			return i + j, describe(r) + " in a BEGIN or END line"
		}
		return i, "line starts like a BEGIN or END line but isn't one"
	}
	return -1, ""
}

// DecorateSeed returns seed in a block labeled for its role, such as
//
//	-----BEGIN USER NKEY SEED-----
//	<seed>
//	-----END USER NKEY SEED-----
//
// for a seed of any role and algorithm. It returns the error decoding seed
// when it doesn't decode, and ErrInvalidBlock when it isn't a seed.
func DecorateSeed(seed []byte) ([]byte, error) {
	seed = bytes.TrimSpace(seed)
	if len(seed) < 2 || seed[0] != 'S' {
		return nil, ErrInvalidBlock
	}
	// the role is the seed's second letter; DecorateBlock decodes the seed
	for _, p := range seedRoles {
		if seed[1] == seedLetter(p) {
			return DecorateBlock(Block(strings.ToUpper(p.String())+" NKEY SEED"), seed)
		}
	}
	return nil, ErrInvalidBlock
}

// DecorateBlock returns value in a block labeled b, which FindBlock reads:
//
//	-----BEGIN <b>-----
//	<value>
//	-----END <b>-----
//
// It returns ErrInvalidBlock when b isn't words of letters, digits and
// underscores, or value doesn't have the shape b calls for, the error
// decoding a seed that doesn't decode, and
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
	// a seed is decoded, without building the key, so a truncated seed or
	// one with a bad checksum is never written
	if endsWith(label, seedWords) {
		_, _, raw, err := DecodeSeed(value)
		clear(raw)
		if err != nil {
			return nil, err
		}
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
// read as FindBlockNonStrict reads it, or ErrNoJWTFound, wrapping the reason
// when there is one.
//
// Deprecated: use FindBlock with BlockJWT to read only well formed armor, or
// FindBlockNonStrict to read what this function reads.
func ParseDecoratedJWT(contents []byte) (string, error) {
	v, err := FindBlockNonStrict(contents, BlockJWT)
	if err == ErrNoBlockFound {
		return "", ErrNoJWTFound
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoJWTFound, err)
	}
	return string(v), nil
}

// ParseDecoratedNKey takes a creds or seed file, decorated or not, finds the
// seed as FindBlockNonStrict finds it and creates a key pair from it. Only
// operator, account and user seeds are accepted.
//
// Deprecated: use FindBlock with BlockSeed and FromSeed to read only well
// formed armor, or FindBlockNonStrict with BlockSeed and FromSeed to read
// what this function reads.
func ParseDecoratedNKey(contents []byte) (KeyPair, error) {
	seed, err := FindBlockNonStrict(contents, BlockSeed)
	if err == ErrNoBlockFound {
		return nil, ErrNoSeedFound
	}
	if errors.Is(err, ErrNoBlockFound) {
		return nil, fmt.Errorf("%w: %w", ErrNoSeedFound, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidNkeySeed, err)
	}
	kp, err := FromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidNkeySeed, err)
	}
	switch role(kp) {
	case PrefixByteOperator, PrefixByteAccount, PrefixByteUser:
		return kp, nil
	}
	kp.Wipe()
	return nil, ErrInvalidNkeySeed
}

// ParseDecoratedUserNKey takes a creds file, decorated or not, finds the seed
// as FindBlockNonStrict finds it and creates a key pair from it. Creds hold
// user seeds, so any other kind of seed returns ErrInvalidUserSeed.
//
// Deprecated: use FindBlock with BlockSeed and FromSeed to read only well
// formed armor, or FindBlockNonStrict with BlockSeed and FromSeed to read
// what this function reads, and check the key is a user key.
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
