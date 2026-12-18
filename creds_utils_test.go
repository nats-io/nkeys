package nkeys

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

func Test_ParseDecoratedJWTBad(t *testing.T) {
	if v, err := ParseDecoratedJWT([]byte("foo")); !errors.Is(err, ErrNoJWTFound) {
		t.Fatalf("ParseDecoratedJWT(foo) = %q, %v; want %v", v, err, ErrNoJWTFound)
	}
}

func Test_ParseDecoratedSeedBad(t *testing.T) {
	if _, err := ParseDecoratedNKey([]byte("foo")); err == nil {
		t.Fatal("Expected error")
	} else if err.Error() != "nkeys: no nkey seed found" {
		t.Fatal(err)
	}
}

const (
	credsSeed      = `SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI`
	credsJwt       = `eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.eyJqdGkiOiJHVDROVU5NRUY3Wk1XQ1JCWFZWVURLUVQ2WllQWjc3VzRKUlFYRDNMMjRIS1VKRUNRSDdRIiwiaWF0IjoxNTkwNzgxNTkzLCJpc3MiOiJBQURXTFRISUNWNFNVQUdGNkVLTlZFVzVCQlA3WVJESUJHV0dHSFo1SkJET1FZQTdHVUZNNkFRVSIsIm5hbWUiOiJPUEVSQVRPUiIsInN1YiI6IlVERTZXVEdMVFRQQ1JKUkpDS0JKUkdWTlpUTElWUjdMRUVFTFI0Q1lXV1dCS0pTN1hZSUtYRFVVIiwibmF0cyI6eyJwdWIiOnt9LCJzdWIiOnt9LCJ0eXBlIjoidXNlciIsInZlcnNpb24iOjJ9fQ.c_XQT04wEoVVNDRjPHeKwe17BOrSpQTcftwIbB7KoNEIz6peZCJDc4-J3emVepHofUOWy7IAo9TlLwYhuGHWAQ`
	decoratedCreds = `-----BEGIN NATS USER JWT-----
eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.eyJqdGkiOiJHVDROVU5NRUY3Wk1XQ1JCWFZWVURLUVQ2WllQWjc3VzRKUlFYRDNMMjRIS1VKRUNRSDdRIiwiaWF0IjoxNTkwNzgxNTkzLCJpc3MiOiJBQURXTFRISUNWNFNVQUdGNkVLTlZFVzVCQlA3WVJESUJHV0dHSFo1SkJET1FZQTdHVUZNNkFRVSIsIm5hbWUiOiJPUEVSQVRPUiIsInN1YiI6IlVERTZXVEdMVFRQQ1JKUkpDS0JKUkdWTlpUTElWUjdMRUVFTFI0Q1lXV1dCS0pTN1hZSUtYRFVVIiwibmF0cyI6eyJwdWIiOnt9LCJzdWIiOnt9LCJ0eXBlIjoidXNlciIsInZlcnNpb24iOjJ9fQ.c_XQT04wEoVVNDRjPHeKwe17BOrSpQTcftwIbB7KoNEIz6peZCJDc4-J3emVepHofUOWy7IAo9TlLwYhuGHWAQ
------END NATS USER JWT------

************************* IMPORTANT *************************
NKEY Seed printed below can be used to sign and prove identity.
NKEYs are sensitive and should be treated as secrets.

-----BEGIN USER NKEY SEED-----
SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI
------END USER NKEY SEED------

*************************************************************
`
)

func Test_ParseDecoratedSeedAndJWT(t *testing.T) {
	// test with and without \r\n
	for _, creds := range [][]byte{[]byte(decoratedCreds),
		bytes.ReplaceAll([]byte(decoratedCreds), []byte{'\n'}, []byte{'\r', '\n'})} {
		kp, err := ParseDecoratedUserNKey(creds)
		if err != nil {
			t.Fatal(err)
		}
		pu, err := kp.Seed()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pu, []byte(credsSeed)) {
			t.Fatal("seeds don't match")
		}

		kp, err = ParseDecoratedNKey(creds)
		if err != nil {
			t.Fatal(err)
		}
		pu, err = kp.Seed()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pu, []byte(credsSeed)) {
			t.Fatal("seeds don't match")
		}

		jwt, err := ParseDecoratedJWT(creds)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal([]byte(jwt), []byte(credsJwt)) {
			t.Fatal("jwt don't match")
		}
	}
}

func Test_ParseDecoratedUserNKeyEdgeCases(t *testing.T) {
	// Bare PQ user seed with trailing newline/spaces.
	user, err := CreateUser(AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	userSeed, _ := user.Seed()
	parsed, err := ParseDecoratedUserNKey(append(append([]byte("  "), userSeed...), '\r', '\n'))
	if err != nil {
		t.Fatalf("ParseDecoratedUserNKey(bare PQ user): %v", err)
	}
	gotSeed, _ := parsed.Seed()
	if !bytes.Equal(gotSeed, userSeed) {
		t.Fatal("parsed PQ user seed mismatch")
	}

	// Non-user (account) seed must be rejected by ParseDecoratedUserNKey.
	acc, err := CreateAccount(AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	accSeed, _ := acc.Seed()
	if _, err := ParseDecoratedUserNKey(accSeed); !errors.Is(err, ErrInvalidUserSeed) {
		t.Fatalf("ParseDecoratedUserNKey(account) = %v, want %v", err, ErrInvalidUserSeed)
	}

	// Missing seed and decorated non-NKey seed must fail cleanly.
	if _, err := ParseDecoratedUserNKey([]byte("no seed here")); !errors.Is(err, ErrNoSeedFound) {
		t.Fatalf("ParseDecoratedUserNKey(none) = %v, want %v", err, ErrNoSeedFound)
	}
	badDecorated := []byte("-----BEGIN NATS USER JWT-----\nfoo\n------END NATS USER JWT------\n-----BEGIN USER NKEY SEED-----\nSXINVALID\n------END USER NKEY SEED------\n")
	if _, err := ParseDecoratedNKey(badDecorated); !errors.Is(err, ErrInvalidNkeySeed) {
		t.Fatalf("ParseDecoratedNKey(SX in decorated) = %v, want %v", err, ErrInvalidNkeySeed)
	}
	if _, err := ParseDecoratedNKey([]byte("SUBADSEED")); err == nil {
		t.Fatal("expected error for malformed SU seed")
	}
}

// seeds of each role, for the label checks
func roleSeeds(t *testing.T) map[PrefixByte]string {
	t.Helper()
	seeds := map[PrefixByte]string{}
	for _, role := range []PrefixByte{PrefixByteOperator, PrefixByteAccount, PrefixByteUser, PrefixByteServer, PrefixByteCluster} {
		kp, err := CreatePair(role, AlgEd25519)
		if err != nil {
			t.Fatal(err)
		}
		seed, _ := kp.Seed()
		seeds[role] = string(seed)
	}
	xkp, err := CreateCurveKeys(AlgX25519)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := xkp.Seed()
	seeds[PrefixByteCurve] = string(seed)
	return seeds
}

func Test_FindBlockRoundTrip(t *testing.T) {
	seeds := roleSeeds(t)
	for b, v := range map[Block]string{
		BlockJWT:                     credsJwt,
		BlockOperatorJWT:             credsJwt,
		BlockAccountJWT:              credsJwt,
		BlockUserJWT:                 credsJwt,
		BlockSeed:                    credsSeed,
		BlockOperatorSeed:            seeds[PrefixByteOperator],
		BlockAccountSeed:             seeds[PrefixByteAccount],
		BlockUserSeed:                seeds[PrefixByteUser],
		BlockServerSeed:              seeds[PrefixByteServer],
		BlockClusterSeed:             seeds[PrefixByteCluster],
		BlockCurveSeed:               seeds[PrefixByteCurve],
		Block("NATS ACTIVATION JWT"): credsJwt,
		Block("MY THING"):            "anything-goes.here=",
	} {
		d, err := DecorateBlock(b, []byte(v))
		if err != nil {
			t.Fatalf("DecorateBlock(%q): %v", b, err)
		}
		got, err := FindBlock(d, b)
		if err != nil || string(got) != v {
			t.Fatalf("FindBlock(%q) = %q, %v", b, got, err)
		}
	}
}

// the writer uses five hyphens on both lines, as PEM does
func Test_DecorateBlockLayout(t *testing.T) {
	for b, v := range map[Block]string{BlockUserJWT: credsJwt, BlockUserSeed: credsSeed} {
		got, err := DecorateBlock(b, []byte(v))
		if err != nil {
			t.Fatal(err)
		}
		want := "-----BEGIN " + string(b) + "-----\n" + v + "\n-----END " + string(b) + "-----\n"
		if string(got) != want {
			t.Fatalf("DecorateBlock(%q) =\n%s\nwant\n%s", b, got, want)
		}
		if cap(got) != len(got) {
			t.Fatalf("DecorateBlock(%q) sized %d for %d bytes", b, cap(got), len(got))
		}
	}
}

// files written with six hyphens on the END line still read
func Test_FindBlockSixHyphenEnd(t *testing.T) {
	if v, err := FindBlock([]byte(decoratedCreds), BlockUserJWT); err != nil || string(v) != credsJwt {
		t.Fatalf("FindBlock(jwt) = %q, %v", v, err)
	}
	if v, err := FindBlock([]byte(decoratedCreds), BlockUserSeed); err != nil || string(v) != credsSeed {
		t.Fatalf("FindBlock(seed) = %q, %v", v, err)
	}
}

func Test_DecorateBlockRejects(t *testing.T) {
	for name, c := range map[string]struct {
		b Block
		v string
	}{
		"empty label":      {"", credsJwt},
		"newline in label": {"NATS USER JWT-----\n-----BEGIN USER NKEY SEED", credsSeed},
		"dash in label":    {"NON-USER JWT", credsJwt},
		"seed as jwt":      {BlockJWT, credsSeed},
		"jwt as seed":      {BlockSeed, credsJwt},
		"wrong role":       {BlockAccountSeed, credsSeed},
		"whitespace value": {Block("MY THING"), "a b"},
		"block in value":   {BlockJWT, credsJwt + "\n------END NATS USER JWT------"},
	} {
		if _, err := DecorateBlock(c.b, []byte(c.v)); !errors.Is(err, ErrInvalidBlock) {
			t.Fatalf("%s: DecorateBlock = %v, want %v", name, err, ErrInvalidBlock)
		}
	}
}

// decorated or not, with the whitespace templates and editors add, the same
// values are found
func Test_FindBlockTransparent(t *testing.T) {
	for name, in := range map[string]string{
		"creds":       decoratedCreds,
		"crlf":        strings.ReplaceAll(decoratedCreds, "\n", "\r\n"),
		"yaml":        "  " + strings.ReplaceAll(decoratedCreds, "\n", " \r\n  "),
		"blank-lines": strings.ReplaceAll(decoratedCreds, "\n", "\n\n"),
		"no-final-nl": strings.TrimRight(decoratedCreds, "\n"),
		"one-line":    strings.Join(strings.Fields(decoratedCreds), " "),
		"seed-first":  decoratedCreds[strings.Index(decoratedCreds, "*****"):] + decoratedCreds[:strings.Index(decoratedCreds, "*****")],
	} {
		if v, err := FindBlock([]byte(in), BlockUserJWT); err != nil || string(v) != credsJwt {
			t.Fatalf("%s: jwt = %q, %v", name, v, err)
		}
		if v, err := FindBlock([]byte(in), BlockUserSeed); err != nil || string(v) != credsSeed {
			t.Fatalf("%s: seed = %q, %v", name, v, err)
		}
	}
	for _, tc := range []struct {
		in   string
		b    Block
		want string
	}{
		{credsJwt + "\n", BlockJWT, credsJwt},
		{"  " + credsJwt + " \r\n", BlockUserJWT, credsJwt},
		{credsSeed + "\r\n", BlockSeed, credsSeed},
		{" " + credsSeed, BlockUserSeed, credsSeed},
		{"# a seed file\n  " + credsSeed + "\n", BlockSeed, credsSeed},
		{"# a jwt file\r\n" + credsJwt + "\r\n", BlockJWT, credsJwt},
	} {
		if v, err := FindBlock([]byte(tc.in), tc.b); err != nil || string(v) != tc.want {
			t.Fatalf("bare %q: FindBlock(%q) = %q, %v", tc.in, tc.b, v, err)
		}
	}
}

func Test_FindBlockKinds(t *testing.T) {
	seeds := roleSeeds(t)
	seedBlock := "-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n------END USER NKEY SEED------\n"
	for name, c := range map[string]struct {
		in   string
		b    Block
		want error
	}{
		"bare seed as jwt":       {credsSeed, BlockJWT, ErrNoBlockFound},
		"seed-only file as jwt":  {seedBlock, BlockJWT, ErrNoBlockFound},
		"seed in jwt block":      {"-----BEGIN NATS USER JWT-----\n" + credsSeed + "\n------END NATS USER JWT------\n", BlockJWT, ErrInvalidBlock},
		"dotted seed as jwt":     {credsSeed + ".a.b", BlockJWT, ErrNoBlockFound},
		"bare jwt as seed":       {credsJwt, BlockSeed, ErrNoBlockFound},
		"account seed in user":   {strings.Replace(seedBlock, credsSeed, seeds[PrefixByteAccount], 1), BlockSeed, ErrInvalidBlock},
		"bare account as user":   {seeds[PrefixByteAccount], BlockUserSeed, ErrNoBlockFound},
		"user block as account":  {seedBlock, BlockAccountSeed, ErrNoBlockFound},
		"begin/end disagree":     {"-----BEGIN NATS ACCOUNT JWT-----\n" + credsJwt + "\n------END NATS USER JWT------\n", BlockJWT, nil},
		"label word, not suffix": {"-----BEGIN NATS USER JWTX-----\n" + credsJwt + "\n------END NATS USER JWTX------\n", BlockJWT, ErrNoBlockFound},
		"empty":                  {" \n ", BlockJWT, ErrNoBlockFound},
		"empty label":            {credsJwt, "", ErrInvalidBlock},
	} {
		if v, err := FindBlock([]byte(c.in), c.b); !errors.Is(err, c.want) {
			t.Fatalf("%s: FindBlock = %q, %v; want %v", name, v, err, c.want)
		}
	}
}

// the value aliases contents, so wiping contents wipes it
func Test_FindBlockAliases(t *testing.T) {
	c := []byte(decoratedCreds)
	v, err := FindBlock(c, BlockSeed)
	if err != nil {
		t.Fatal(err)
	}
	clear(c)
	if !bytes.Equal(v, make([]byte, len(v))) {
		t.Fatal("value doesn't alias contents")
	}
}

// a damaged seed is found and reported with the reason, not as missing
func Test_ParseDecoratedNKeyDamagedSeed(t *testing.T) {
	damaged := credsSeed[:len(credsSeed)-1] + "A"
	if damaged == credsSeed {
		damaged = credsSeed[:len(credsSeed)-1] + "B"
	}
	_, want := FromSeed([]byte(damaged))
	if want == nil {
		t.Fatal("expected the damaged seed to fail")
	}
	for name, in := range map[string]string{
		"bare":  "  " + damaged + " \r\n",
		"block": strings.Replace(decoratedCreds, credsSeed, damaged, 1),
	} {
		if _, err := ParseDecoratedNKey([]byte(in)); !errors.Is(err, want) {
			t.Fatalf("%s: ParseDecoratedNKey = %v, want %v", name, err, want)
		}
	}
}

// the deprecated functions keep their contracts on top of FindBlock
func Test_ParseDecoratedRoles(t *testing.T) {
	seeds := roleSeeds(t)
	for role, seed := range seeds {
		_, err := ParseDecoratedNKey([]byte(seed))
		ok := role == PrefixByteOperator || role == PrefixByteAccount || role == PrefixByteUser
		if ok != (err == nil) || (!ok && !errors.Is(err, ErrInvalidNkeySeed)) {
			t.Fatalf("ParseDecoratedNKey(%v) = %v", role, err)
		}
		_, err = ParseDecoratedUserNKey([]byte(seed))
		if ok := role == PrefixByteUser; ok != (err == nil) || (!ok && !errors.Is(err, ErrInvalidNkeySeed) && !errors.Is(err, ErrInvalidUserSeed)) {
			t.Fatalf("ParseDecoratedUserNKey(%v) = %v", role, err)
		}
	}
	if v, err := ParseDecoratedJWT([]byte(credsSeed)); !errors.Is(err, ErrNoJWTFound) {
		t.Fatalf("ParseDecoratedJWT(seed) = %q, %v", v, err)
	}
}

// the deprecated functions keep their errors and wrap FindBlock's reason
func Test_ParseDecoratedKeepsReason(t *testing.T) {
	jwtHoldsSeed := strings.Replace(decoratedCreds, credsJwt, credsSeed, 1)
	if _, err := ParseDecoratedJWT([]byte(jwtHoldsSeed)); !errors.Is(err, ErrNoJWTFound) || !errors.Is(err, ErrInvalidBlock) {
		t.Fatalf("ParseDecoratedJWT(seed in jwt block) = %v", err)
	}
	tooBig := []byte(decoratedCreds + strings.Repeat(" ", MaxDecoratedSize))
	if _, err := ParseDecoratedJWT(tooBig); !errors.Is(err, ErrNoJWTFound) || !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("ParseDecoratedJWT(too large) = %v", err)
	}
	if _, err := ParseDecoratedNKey(tooBig); !errors.Is(err, ErrInvalidNkeySeed) || !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("ParseDecoratedNKey(too large) = %v", err)
	}
	if _, err := ParseDecoratedJWT([]byte("foo")); err != ErrNoJWTFound {
		t.Fatalf("ParseDecoratedJWT(nothing) = %v, want %v", err, ErrNoJWTFound)
	}
}

// input up to MaxDecoratedSize is read, so a jwt as large as the jwt library
// accepts fits with its seed; larger input is refused before it's scanned
func Test_FindBlockSize(t *testing.T) {
	big := "eyJ" + strings.Repeat("a", 1024*1024-8) + ".b.c"
	creds := strings.Replace(decoratedCreds, credsJwt, big, 1)
	if len(creds) > MaxDecoratedSize {
		t.Fatalf("creds of %d bytes don't fit", len(creds))
	}
	if v, err := FindBlock([]byte(creds), BlockJWT); err != nil || string(v) != big {
		t.Fatalf("FindBlock(large jwt) = %d bytes, %v", len(v), err)
	}
	if v, err := FindBlock([]byte(creds), BlockSeed); err != nil || string(v) != credsSeed {
		t.Fatalf("FindBlock(seed next to large jwt) = %q, %v", v, err)
	}
	tooBig := creds + strings.Repeat(" ", MaxDecoratedSize-len(creds)+1)
	if _, err := FindBlock([]byte(tooBig), BlockSeed); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("FindBlock(too large) = %v, want %v", err, ErrBlockTooLarge)
	}
	if _, err := DecorateBlock(Block("MY THING"), []byte(strings.Repeat("a", MaxDecoratedSize))); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("DecorateBlock(too large) = %v, want %v", err, ErrBlockTooLarge)
	}
}

// seeds of every role and algorithm, classic and post-quantum, are found
// as they were written, and only operator, account and user seeds are
// accepted by ParseDecoratedNKey
func Test_FindBlockAllAlgorithms(t *testing.T) {
	blocks := map[PrefixByte]Block{
		PrefixByteOperator: BlockOperatorSeed,
		PrefixByteAccount:  BlockAccountSeed,
		PrefixByteUser:     BlockUserSeed,
		PrefixByteServer:   BlockServerSeed,
		PrefixByteCluster:  BlockClusterSeed,
		PrefixByteCurve:    BlockCurveSeed,
	}
	lens := map[int]bool{}
	for role, b := range blocks {
		for _, alg := range []Alg{AlgEd25519, AlgX25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgXWingMLDSA44} {
			kp, err := CreatePair(role, alg)
			if err != nil {
				continue // not a pairing nkeys makes
			}
			seed, _ := kp.Seed()
			lens[len(seed)] = true
			d, err := DecorateBlock(b, seed)
			if err != nil {
				t.Fatalf("%v %v: DecorateBlock: %v", role, alg, err)
			}
			for _, in := range [][]byte{d, seed} {
				if v, err := FindBlock(in, b); err != nil || !bytes.Equal(v, seed) {
					t.Fatalf("%v %v: FindBlock(%q) = %q, %v", role, alg, in, v, err)
				}
			}
			_, err = ParseDecoratedNKey(d)
			if ok := role == PrefixByteOperator || role == PrefixByteAccount || role == PrefixByteUser; ok != (err == nil) {
				t.Fatalf("%v %v: ParseDecoratedNKey = %v", role, alg, err)
			}
		}
	}
	if !lens[58] || !lens[maxEncodedSeedLen] {
		t.Fatalf("seed lengths covered %v, want 58 and %d", lens, maxEncodedSeedLen)
	}
}

// a seed is base32: upper case letters and 2 to 7
func Test_FindBlockSeedAlphabet(t *testing.T) {
	for _, c := range []string{"a", "0", "1", "8", "9", "_", "-", "=", "."} {
		bad := credsSeed[:10] + c + credsSeed[11:]
		if v, err := FindBlock([]byte(bad), BlockSeed); !errors.Is(err, ErrNoBlockFound) {
			t.Fatalf("bare seed with %q: FindBlock = %q, %v", c, v, err)
		}
		in := "-----BEGIN USER NKEY SEED-----\n" + bad + "\n------END USER NKEY SEED------\n"
		if v, err := FindBlock([]byte(in), BlockSeed); !errors.Is(err, ErrInvalidBlock) {
			t.Fatalf("seed block with %q: FindBlock = %q, %v", c, v, err)
		}
		if _, err := DecorateBlock(BlockUserSeed, []byte(bad)); !errors.Is(err, ErrInvalidBlock) {
			t.Fatalf("DecorateBlock with %q: %v", c, err)
		}
	}
}

// a block labeled as asked must be whole, as PEM readers require: a broken
// a jwt block that isn't whole or doesn't hold a jwt is invalid; armor
// that isn't well formed is never a block; other blocks, whole or not, are
// skipped, as Go's encoding/pem skips them
func Test_FindBlockBrokenArmor(t *testing.T) {
	jwtBlock := "-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n-----END NATS USER JWT-----\n"
	seedBlock := "-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n-----END USER NKEY SEED-----\n"
	nbsp := strings.Replace(jwtBlock, "BEGIN ", "BEGIN\u00a0", 1)
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"no end":               {"-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n", ErrInvalidBlock},
		"no end, then a block": {"-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n" + seedBlock, ErrInvalidBlock},
		"not a value":          {strings.Replace(jwtBlock, credsJwt, "helloworld", 1), ErrInvalidBlock},
		"two words":            {strings.Replace(jwtBlock, credsJwt, "hello world", 1), ErrInvalidBlock},
		"split jwt":            {strings.Replace(jwtBlock, credsJwt, credsJwt[:40]+"\n"+credsJwt[40:], 1), ErrInvalidBlock},
		"empty":                {strings.Replace(jwtBlock, credsJwt, "", 1), ErrInvalidBlock},
		"nbsp alone":           {nbsp, ErrNoBlockFound},
		"nbsp with a seed":     {seedBlock + nbsp, ErrNoBlockFound},
		"nbsp in label":        {strings.Replace(jwtBlock, "NATS USER", "NATS\u00a0USER", 1), ErrNoBlockFound},
		"end with no begin":    {credsJwt + "\n-----END NATS USER JWT-----\n", ErrNoBlockFound},
		"broken other, none":   {strings.Replace(seedBlock, "END USER", "END USR", 1), ErrNoBlockFound},
	} {
		if v, err := FindBlock([]byte(c.in), BlockJWT); !errors.Is(err, c.want) {
			t.Errorf("%s: FindBlock = %q, %v; want %v", name, v, err, c.want)
		}
	}
	for name, in := range map[string]string{
		"end typo":               strings.Replace(jwtBlock, "END NATS USER", "END NATS USR", 1),
		"end typo, with seed":    seedBlock + strings.Replace(jwtBlock, "END NATS USER", "END NATS USR", 1),
		"other first":            seedBlock + jwtBlock,
		"other with no end":      "-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n" + jwtBlock,
		"other with end typo":    strings.Replace(seedBlock, "END USER", "END USR", 1) + jwtBlock,
		"other with nbsp":        strings.Replace(seedBlock, "BEGIN ", "BEGIN\u00a0", 1) + jwtBlock,
		"bad first, good second": strings.Replace(jwtBlock, credsJwt, "helloworld", 1) + jwtBlock,
		"lower case markers":     strings.ToLower(jwtBlock[:30]) + credsJwt + "\n-----end nats user jwt-----\n",
		"six hyphens on end":     "-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n------END NATS USER JWT------\n",
		"dashes in a comment":    "# --- my creds ---\n" + jwtBlock,
	} {
		if v, err := FindBlock([]byte(in), BlockJWT); err != nil || string(v) != credsJwt {
			t.Errorf("%s: FindBlock = %q, %v", name, v, err)
		}
	}
}

// layouts of block pieces, one piece per line, checking which value is
// returned or which error
func Test_FindBlockLayouts(t *testing.T) {
	const jwt2 = "eyJhIjoiYiJ9.eyJhIjoiYiJ9.QkJC"
	pieces := map[string]string{
		"begin-jwt":       "-----BEGIN NATS USER JWT-----",
		"end-jwt":         "-----END NATS USER JWT-----",
		"begin-seed":      "-----BEGIN USER NKEY SEED-----",
		"end-seed":        "-----END USER NKEY SEED-----",
		"begin-jwt-nbsp":  "-----BEGIN\u00a0NATS USER JWT-----",
		"end-wrong-label": "-----END NATS USR JWT-----",
		"jwt":             credsJwt,
		"jwt2":            jwt2,
		"seed":            credsSeed,
		"helloworld":      "helloworld",
		"comment":         "# a comment",
	}
	for _, c := range []struct {
		layout string
		want   string // the piece returned
		err    error
	}{
		// found
		{"begin-jwt jwt end-jwt", "jwt", nil},
		{"jwt", "jwt", nil},
		{"comment jwt", "jwt", nil},
		{"begin-seed seed end-seed begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-jwt jwt end-jwt begin-seed seed end-seed", "jwt", nil},
		{"begin-jwt jwt end-jwt begin-jwt jwt2 end-jwt", "jwt", nil},
		{"begin-jwt jwt end-jwt begin-jwt helloworld end-jwt", "jwt", nil},
		{"comment begin-jwt jwt end-jwt comment", "jwt", nil},
		// nothing after the block asked for is read
		{"begin-jwt jwt end-jwt begin-seed seed", "jwt", nil},
		{"begin-jwt jwt end-jwt begin-seed seed end-wrong-label", "jwt", nil},
		{"begin-jwt jwt end-jwt end-seed", "jwt", nil},
		{"begin-jwt jwt end-jwt begin-jwt-nbsp", "jwt", nil},
		{"begin-jwt jwt end-jwt end-jwt", "jwt", nil},
		// skipped: a stray END, a BEGIN with no END, a broken block, as Go's
		// encoding/pem skips them
		{"begin-jwt-nbsp jwt2 end-jwt begin-jwt jwt end-jwt", "jwt", nil},
		{"end-jwt begin-jwt jwt end-jwt", "jwt", nil},
		{"end-seed begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-seed seed end-wrong-label begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-seed begin-jwt jwt end-jwt end-seed", "jwt", nil},
		{"begin-seed seed begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-jwt begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-jwt jwt2 begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-jwt begin-jwt jwt end-jwt end-jwt", "jwt", nil},
		{"begin-jwt helloworld end-jwt begin-jwt jwt end-jwt", "jwt", nil},
		{"begin-jwt jwt end-wrong-label", "jwt", nil},
		{"begin-jwt jwt end-seed", "jwt", nil},
		// none
		{"", "", ErrNoBlockFound},
		{"comment", "", ErrNoBlockFound},
		{"seed", "", ErrNoBlockFound},
		{"begin-seed seed end-seed", "", ErrNoBlockFound},
		{"begin-seed seed end-seed comment", "", ErrNoBlockFound},
		// armor that isn't well formed is never a block, and turns off reading
		// the file as undecorated
		{"begin-jwt-nbsp jwt end-jwt", "", ErrNoBlockFound},
		{"begin-jwt-nbsp jwt", "", ErrNoBlockFound},
		{"begin-seed seed end-seed begin-jwt-nbsp jwt end-jwt", "", ErrNoBlockFound},
		{"jwt end-jwt", "", ErrNoBlockFound},
		{"end-jwt", "", ErrNoBlockFound},
		{"begin-seed seed", "", ErrNoBlockFound},
		{"begin-seed seed end-wrong-label", "", ErrNoBlockFound},
		{"begin-seed seed end-seed end-jwt", "", ErrNoBlockFound},
		// a jwt block seen, but none whole with a jwt in it
		{"begin-jwt jwt", "", ErrInvalidBlock},
		{"begin-jwt", "", ErrInvalidBlock},
		{"begin-jwt end-jwt", "", ErrInvalidBlock},
		{"begin-jwt helloworld end-jwt", "", ErrInvalidBlock},
		{"begin-jwt seed end-jwt", "", ErrInvalidBlock},
		{"begin-jwt jwt jwt end-jwt", "", ErrInvalidBlock},
		{"begin-jwt jwt jwt2 end-jwt", "", ErrInvalidBlock},
		{"begin-jwt comment jwt end-jwt", "", ErrInvalidBlock},
		{"begin-jwt begin-seed seed end-seed jwt end-jwt", "", ErrInvalidBlock},
	} {
		var lines []string
		for _, p := range strings.Fields(c.layout) {
			lines = append(lines, pieces[p])
		}
		v, err := FindBlock([]byte(strings.Join(lines, "\n")), BlockJWT)
		if !errors.Is(err, c.err) || string(v) != pieces[c.want] {
			t.Errorf("%q: FindBlock = %q, %v; want %s, %v", c.layout, v, err, c.want, c.err)
		}
	}
}

// creds need both blocks: junk outside them stops neither read, a broken
// block stops its own
func Test_FindBlockCredsBothReads(t *testing.T) {
	jwtBlock := "-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n-----END NATS USER JWT-----\n"
	seedBlock := "-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n-----END USER NKEY SEED-----\n"
	for name, junk := range map[string]string{
		"stray end":  "-----END NATS USER JWT-----\n",
		"no end":     "-----BEGIN NATS USER JWT-----\n" + credsJwt + "\n",
		"nbsp begin": "-----BEGIN\u00a0USER NKEY SEED-----\n",
	} {
		for where, in := range map[string]string{
			"before":  junk + jwtBlock + seedBlock,
			"between": jwtBlock + junk + seedBlock,
			"after":   jwtBlock + seedBlock + junk,
		} {
			_, jerr := FindBlock([]byte(in), BlockUserJWT)
			_, serr := FindBlock([]byte(in), BlockUserSeed)
			if jerr != nil || serr != nil {
				t.Errorf("%s %s: jwt %v, seed %v", name, where, jerr, serr)
			}
		}
	}
	broken := strings.Replace(jwtBlock, credsJwt, "# a comment\n"+credsJwt, 1) + seedBlock
	if _, err := FindBlock([]byte(broken), BlockUserJWT); !errors.Is(err, ErrInvalidBlock) {
		t.Errorf("comment in the jwt block: jwt %v", err)
	}
	if _, err := FindBlock([]byte(broken), BlockUserSeed); err != nil {
		t.Errorf("comment in the jwt block: seed %v", err)
	}
}

// errors say where the problem is, in lines and characters from 1, and
// never include the value
func Test_FindBlockErrorPosition(t *testing.T) {
	const (
		begin = "-----BEGIN NATS USER JWT-----\n"
		end   = "-----END NATS USER JWT-----\n"
	)
	bad := credsSeed[:3] + "a" + credsSeed[4:]
	for _, c := range []struct {
		name string
		in   string
		b    Block
		want error
		msg  string
	}{
		{"no end", begin + credsJwt + "\n", BlockJWT, ErrInvalidBlock,
			"line 1, col 1: NATS USER JWT has no matching END"},
		{"no end, another begin", "# creds\n" + begin + credsJwt + "\n" + begin + credsJwt + "\n" + end, BlockJWT, nil, ""},
		{"no end, then a seed", begin + credsJwt + "\n-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n-----END USER NKEY SEED-----\n", BlockJWT, ErrInvalidBlock,
			"line 1, col 1: NATS USER JWT has no matching END"},
		{"end label isn't checked", begin + credsJwt + "\n-----END NATS USR JWT-----\n", BlockJWT, nil, ""},
		{"comment inside", begin + "# a comment\n" + credsJwt + "\n" + end, BlockJWT, ErrInvalidBlock,
			"line 2, col 1: unexpected character in a JWT"},
		{"space in value", begin + "  hello world\n" + end, BlockJWT, ErrInvalidBlock,
			"line 2, col 8: unexpected U+0020 ' ' in a JWT"},
		{"split jwt", begin + credsJwt[:40] + "\n" + credsJwt[40:] + "\n" + end, BlockJWT, ErrInvalidBlock,
			"line 2, col 41: unexpected U+000A '\\n' in a JWT"},
		{"not a jwt", begin + "helloworld\n" + end, BlockJWT, ErrInvalidBlock,
			"line 2, col 1: value isn't a JWT"},
		{"empty", begin + end, BlockJWT, ErrInvalidBlock,
			"line 2, col 1: block has no value"},
		{"bad seed character", "-----BEGIN USER NKEY SEED-----\n" + bad + "\n-----END USER NKEY SEED-----\n", BlockSeed, ErrInvalidBlock,
			"line 2, col 4: unexpected character in a user seed"},
		{"nbsp", "-----BEGIN\u00a0NATS USER JWT-----\n" + credsJwt + "\n" + end, BlockJWT, ErrNoBlockFound,
			"line 1, col 11: unexpected U+00A0 '\\u00a0' in a BEGIN or END line"},
		{"nbsp, indented with nbsp", "\u00a0\u00a0-----BEGIN NATS\u00a0USER JWT-----\r\n" + credsJwt + "\r\n" + end, BlockJWT, ErrNoBlockFound,
			"line 1, col 18: unexpected U+00A0 '\\u00a0' in a BEGIN or END line"},
		{"nbsp on line 4", "# creds\n-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n-----END\u00a0USER NKEY SEED-----\n", BlockJWT, ErrNoBlockFound,
			"line 4, col 9: unexpected U+00A0 '\\u00a0' in a BEGIN or END line"},
		{"comment like armor", "  # ---- BEGIN notes\n" + credsSeed + "\n", BlockSeed, ErrNoBlockFound,
			"line 1, col 5: line starts like a BEGIN or END line but isn't one"},
		{"no block", "-----BEGIN USER NKEY SEED-----\n" + credsSeed + "\n-----END USER NKEY SEED-----\n", BlockJWT, ErrNoBlockFound, ""},
	} {
		v, err := FindBlock([]byte(c.in), c.b)
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: FindBlock = %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: FindBlock = %q, %v; want %v", c.name, v, err, c.want)
			continue
		}
		want := c.want.Error()
		if c.msg != "" {
			want += ": " + c.msg
		}
		if err.Error() != want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, err, want)
		}
		if strings.Contains(err.Error(), credsSeed[:8]) || strings.Contains(err.Error(), bad[:8]) || strings.Contains(err.Error(), credsJwt[:8]) {
			t.Errorf("%s: error has the value: %s", c.name, err)
		}
	}
	// the deprecated functions keep the position
	_, err := ParseDecoratedJWT([]byte(begin + "helloworld\n" + end))
	if !errors.Is(err, ErrNoJWTFound) || !errors.Is(err, ErrInvalidBlock) || !strings.HasSuffix(err.Error(), "line 2, col 1: value isn't a JWT") {
		t.Errorf("ParseDecoratedJWT = %v", err)
	}
}

// files 2.14 (nkeys v0.4.17, jwt v2.8.3) read that FindBlock doesn't, each
// a broken BEGIN or END line around a good value: those readers ignored
// labels and looked only for a token between lines of hyphens, and the seed
// reader fell back to any line starting with SO, SA or SU. RFC 7468 doesn't
// allow these, but FindBlockNonStrict reads them. A mismatched END label,
// which RFC 7468 lets a reader ignore, is read by both.
func Test_FindBlockNotReadSince214(t *testing.T) {
	const (
		jwtBegin  = "-----BEGIN NATS USER JWT-----\n"
		jwtEnd    = "------END NATS USER JWT------\n"
		seedBegin = "-----BEGIN USER NKEY SEED-----\n"
		seedEnd   = "------END USER NKEY SEED------\n"
	)
	jwtBlock := jwtBegin + credsJwt + "\n" + jwtEnd
	seedBlock := seedBegin + credsSeed + "\n" + seedEnd
	nbsp := func(s string) string { return strings.Replace(s, "BEGIN ", "BEGIN\u00a0", 1) }
	foo := func(s string) string {
		return strings.NewReplacer("NATS USER JWT", "FOO", "USER NKEY SEED", "FOO").Replace(s)
	}
	for _, c := range []struct {
		name      string
		in        string
		jwt, seed bool // read now
		jwtErr    error
		seedErr   error
	}{
		// creds: a client needs both
		{"creds, nbsp in the jwt BEGIN", nbsp(jwtBlock) + seedBlock, false, true, ErrNoBlockFound, nil},
		{"creds, nbsp in the seed BEGIN", jwtBlock + nbsp(seedBlock), true, false, nil, ErrNoBlockFound},
		{"creds, jwt END deleted", jwtBegin + credsJwt + "\n" + seedBlock, false, true, ErrInvalidBlock, nil},
		{"creds, truncated in the seed block", jwtBlock + seedBegin + credsSeed + "\n", true, false, nil, ErrInvalidBlock},
		{"creds, labels that aren't nats labels", foo(jwtBlock + seedBlock), false, false, ErrNoBlockFound, ErrNoBlockFound},
		{"creds, jwt END label typo", jwtBegin + credsJwt + "\n------END NATS USR JWT------\n" + seedBlock, true, true, nil, nil},
		// jwt files
		{"jwt file, nbsp in BEGIN", nbsp(jwtBlock), false, false, ErrNoBlockFound, ErrNoBlockFound},
		{"jwt file, label that isn't a nats label", foo(jwtBlock), false, false, ErrNoBlockFound, ErrNoBlockFound},
		{"jwt file, END label typo", jwtBegin + credsJwt + "\n------END NATS USR JWT------\n", true, false, nil, ErrNoBlockFound},
		// seed files
		{"seed file, nbsp in BEGIN", nbsp(seedBlock), false, false, ErrNoBlockFound, ErrNoBlockFound},
		{"seed file, END deleted", seedBegin + credsSeed + "\n", false, false, ErrNoBlockFound, ErrInvalidBlock},
		{"seed file, label that isn't a nats label", foo(seedBlock), false, false, ErrNoBlockFound, ErrNoBlockFound},
	} {
		v, err := FindBlock([]byte(c.in), BlockJWT)
		if (err == nil) != c.jwt || (c.jwt && string(v) != credsJwt) || (!c.jwt && !errors.Is(err, c.jwtErr)) {
			t.Errorf("%s: jwt %q, %v", c.name, v, err)
		}
		v, err = FindBlock([]byte(c.in), BlockSeed)
		if (err == nil) != c.seed || (c.seed && string(v) != credsSeed) || (!c.seed && !errors.Is(err, c.seedErr)) {
			t.Errorf("%s: seed %q, %v", c.name, v, err)
		}
	}
	// FindBlockNonStrict and the deprecated functions clients call read
	// them all, as 2.14 did
	for _, in := range []string{
		nbsp(jwtBlock) + seedBlock,
		jwtBlock + nbsp(seedBlock),
		jwtBegin + credsJwt + "\n" + seedBlock,
		jwtBlock + seedBegin + credsSeed + "\n",
		foo(jwtBlock + seedBlock),
	} {
		if v, err := FindBlockNonStrict([]byte(in), BlockJWT); err != nil || string(v) != credsJwt {
			t.Errorf("FindBlockNonStrict(jwt) = %q, %v\n%s", v, err, in)
		}
		if v, err := FindBlockNonStrict([]byte(in), BlockSeed); err != nil || string(v) != credsSeed {
			t.Errorf("FindBlockNonStrict(seed) = %q, %v\n%s", v, err, in)
		}
		if v, err := ParseDecoratedJWT([]byte(in)); err != nil || v != credsJwt {
			t.Errorf("ParseDecoratedJWT = %q, %v\n%s", v, err, in)
		}
		if _, err := ParseDecoratedUserNKey([]byte(in)); err != nil {
			t.Errorf("ParseDecoratedUserNKey = %v\n%s", err, in)
		}
	}
	for _, in := range []string{nbsp(jwtBlock), foo(jwtBlock)} {
		if v, err := FindBlockNonStrict([]byte(in), BlockJWT); err != nil || string(v) != credsJwt {
			t.Errorf("FindBlockNonStrict(jwt file) = %q, %v\n%s", v, err, in)
		}
	}
	for _, in := range []string{nbsp(seedBlock), seedBegin + credsSeed + "\n", foo(seedBlock)} {
		if v, err := FindBlockNonStrict([]byte(in), BlockSeed); err != nil || string(v) != credsSeed {
			t.Errorf("FindBlockNonStrict(seed file) = %q, %v\n%s", v, err, in)
		}
	}
}

// where 2.14 returned a value of the wrong kind with no error, such as the
// seed for the jwt, FindBlockNonStrict fails
func Test_FindBlockNonStrictWrongValue(t *testing.T) {
	const (
		jwtBegin  = "-----BEGIN NATS USER JWT-----\n"
		jwtEnd    = "------END NATS USER JWT------\n"
		seedBegin = "-----BEGIN USER NKEY SEED-----\n"
		seedEnd   = "------END USER NKEY SEED------\n"
	)
	seedBlock := seedBegin + credsSeed + "\n" + seedEnd
	for name, c := range map[string]struct {
		in string
		b  Block
	}{
		"comment in the jwt block, 2.14 gave the seed": {jwtBegin + "# a comment\n" + credsJwt + "\n" + jwtEnd + seedBlock, BlockJWT},
		"jwt twice in its block, 2.14 gave the seed":   {jwtBegin + credsJwt + "\n" + credsJwt + "\n" + jwtEnd + seedBlock, BlockJWT},
		"helloworld in the jwt block":                  {jwtBegin + "helloworld\n" + jwtEnd + seedBlock, BlockJWT},
		"values swapped, jwt":                          {jwtBegin + credsSeed + "\n" + jwtEnd + seedBegin + credsJwt + "\n" + seedEnd, BlockJWT},
		"values swapped, seed":                         {jwtBegin + credsSeed + "\n" + jwtEnd + seedBegin + credsJwt + "\n" + seedEnd, BlockSeed},
		"jwt file, comment inside, 2.14 gave the file": {jwtBegin + "# a comment\n" + credsJwt + "\n" + jwtEnd, BlockJWT},
	} {
		if v, err := FindBlockNonStrict([]byte(c.in), c.b); err == nil {
			t.Errorf("%s: FindBlockNonStrict = %q", name, v)
		}
	}
}

// in any layout of pieces, FindBlockNonStrict and the deprecated functions
// never return a value of the wrong kind
func Test_FindBlockNonStrictNeverWrongKind(t *testing.T) {
	pieces := []string{
		"-----BEGIN NATS USER JWT-----", "-----END NATS USER JWT-----", "------END NATS USER JWT------",
		"-----BEGIN USER NKEY SEED-----", "-----END USER NKEY SEED-----",
		"-----BEGIN\u00a0NATS USER JWT-----", "-----BEGIN FOO-----", "-----END FOO-----",
		credsJwt, credsSeed, "helloworld", "# a comment", "",
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var lines []string
		for range 1 + r.IntN(7) {
			lines = append(lines, pieces[r.IntN(len(pieces))])
		}
		in := []byte(strings.Join(lines, []string{"\n", "\r\n", " "}[r.IntN(3)]))
		if v, err := FindBlockNonStrict(in, BlockJWT); err == nil && string(v) != credsJwt {
			t.Fatalf("jwt = %q from\n%s", v, in)
		}
		if v, err := FindBlockNonStrict(in, BlockSeed); err == nil && string(v) != credsSeed {
			t.Fatalf("seed = %q from\n%s", v, in)
		}
		if v, err := ParseDecoratedJWT(in); err == nil && v != credsJwt {
			t.Fatalf("ParseDecoratedJWT = %q from\n%s", v, in)
		}
	}
}

// badCRC returns seed with its last character changed, so it has the shape
// of a seed but its checksum doesn't match
func badCRC(seed string) string {
	last := seed[len(seed)-1]
	c := byte('A')
	if last == 'A' {
		c = 'B'
	}
	return seed[:len(seed)-1] + string(c)
}

// a seed of every role and algorithm is labeled for its role, and FindBlock
// reads it back with that role's block
func Test_DecorateSeedLabels(t *testing.T) {
	for _, c := range []struct {
		pre  PrefixByte
		algs []Alg
		b    Block
	}{
		{PrefixByteOperator, []Alg{AlgEd25519, AlgMLDSA44}, BlockOperatorSeed},
		{PrefixByteAccount, []Alg{AlgEd25519, AlgMLDSA65}, BlockAccountSeed},
		{PrefixByteUser, []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}, BlockUserSeed},
		{PrefixByteServer, []Alg{AlgEd25519, AlgMLDSA44}, BlockServerSeed},
		{PrefixByteCluster, []Alg{AlgEd25519, AlgMLDSA44}, BlockClusterSeed},
		{PrefixByteCurve, []Alg{AlgX25519, AlgXWingMLDSA44}, BlockCurveSeed},
	} {
		for _, alg := range c.algs {
			kp, err := CreatePair(c.pre, alg)
			if err != nil {
				t.Fatalf("%v %v: %v", c.pre, alg, err)
			}
			seed, _ := kp.Seed()
			d, err := DecorateSeed(append(seed, '\n'))
			if err != nil {
				t.Fatalf("%v %v: DecorateSeed = %v", c.pre, alg, err)
			}
			want := blockDashes + "BEGIN " + string(c.b) + blockDashes + "\n" + string(seed) + "\n" + blockDashes + "END " + string(c.b) + blockDashes + "\n"
			if string(d) != want {
				t.Fatalf("%v %v: DecorateSeed wrote a different block", c.pre, alg)
			}
			if v, err := FindBlock(d, c.b); err != nil || !bytes.Equal(v, seed) {
				t.Fatalf("%v %v: FindBlock = %v", c.pre, alg, err)
			}
		}
	}
}

// a seed is decoded before it's written, and the error decoding it is
// returned as is
func Test_DecorateSeedRejects(t *testing.T) {
	if _, err := DecorateBlock(BlockUserSeed, []byte(badCRC(credsSeed))); err != ErrInvalidChecksum {
		t.Fatalf("DecorateBlock = %v, want %v", err, ErrInvalidChecksum)
	}
	if _, err := DecorateSeed([]byte(badCRC(credsSeed))); err != ErrInvalidChecksum {
		t.Fatalf("DecorateSeed = %v, want %v", err, ErrInvalidChecksum)
	}
	for name, v := range map[string]string{
		"a jwt":    credsJwt,
		"a public": "UDXU4RCSJNZOIQHZNWXHXORDPRTGNJAHAHFRGZNEEJCPQTT2M7NLCNF4",
	} {
		if _, err := DecorateSeed([]byte(v)); err != ErrInvalidBlock {
			t.Fatalf("%s: DecorateSeed = %v, want %v", name, err, ErrInvalidBlock)
		}
	}
}
