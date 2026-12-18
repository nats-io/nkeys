package nkeys

import (
	"bytes"
	"errors"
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
		"begin/end disagree":     {"-----BEGIN NATS ACCOUNT JWT-----\n" + credsJwt + "\n------END NATS USER JWT------\n", BlockJWT, ErrNoBlockFound},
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
