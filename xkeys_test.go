// Copyright 2022-2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nkeys

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func testCurveV2(t *testing.T, kp KeyPair) {
	t.Helper()

	if kp.Algorithm() != AlgXWingMLDSA44 || kp.Algorithm().String() != "xwing-ml-dsa-44" {
		t.Fatalf("Expected Algorithm() = AlgXWingMLDSA44, got %v (%q)", kp.Algorithm(), kp.Algorithm().String())
	}

	// Check seed
	seed, err := kp.Seed()
	if err != nil {
		t.Fatalf("Unexpected error retrieving seed: %v", err)
	}
	if len(seed) != 61 || !strings.HasPrefix(string(seed), "SXPQW") {
		t.Fatalf("Expected 61-char SXPQW... seed, got len=%d %q", len(seed), seed)
	}
	alg, _, err := Decode(PrefixByteSeed, seed)
	if err != nil || alg != AlgXWingMLDSA44 {
		t.Fatalf("Decode(PrefixByteSeed) = (%v, %v), want (%v, nil)", alg, err, AlgXWingMLDSA44)
	}
	if pb, salg, _, err := DecodeSeed(seed); err != nil || pb != PrefixByteCurve || salg != AlgXWingMLDSA44 {
		t.Fatalf("DecodeSeed failed: pb=%v alg=%v err=%v", pb, salg, err)
	}

	// Check public key
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Received an error retrieving public key: %v", err)
	}
	if len(pub) != 4053 || !strings.HasPrefix(pub, "XPQW") {
		t.Fatalf("Expected 4053-char XPQW... pubkey, got len=%d prefix=%q", len(pub), pub[:4])
	}
	if !IsValidPublicCurveKey(pub) || !IsValidPublicKey(pub) {
		t.Fatalf("Expected valid public curve key")
	}
	if IsValidCurveID(pub) || IsValidID(pub) {
		t.Fatalf("Full PQ curve public key must not pass IsValidID")
	}

	// Check canonical ID
	id, err := kp.ID()
	if err != nil {
		t.Fatalf("Received an error retrieving ID: %v", err)
	}
	if len(id) != 60 || !strings.HasPrefix(id, "XPQW") {
		t.Fatalf("Expected 60-char XPQW... ID, got len=%d %q", len(id), id)
	}
	if !IsValidCurveID(id) || !IsValidID(id) {
		t.Fatalf("Expected valid curve ID")
	}
	if IsValidPublicCurveKey(id) || IsValidPublicKey(id) {
		t.Fatalf("PQ curve ID must not pass IsValidPublicKey")
	}
	if err := MatchPublicKeyToID(pub, id); err != nil {
		t.Fatalf("MatchPublicKeyToID: %v", err)
	}
	if _, err := FromPublicKey(id); !errors.Is(err, ErrKeyIDNotPublicKey) {
		t.Fatalf("FromPublicKey(id) = %v, want %v", err, ErrKeyIDNotPublicKey)
	}

	// Check private key
	private, err := kp.PrivateKey()
	if err != nil {
		t.Fatalf("Received an error retrieving private key: %v", err)
	}
	if len(private) != 60 || !strings.HasPrefix(string(private), "PPQW") {
		t.Fatalf("Expected 60-char PPQW... private key, got len=%d %q", len(private), private)
	}
	if got := Algorithm(string(private)); got != AlgXWingMLDSA44 {
		t.Fatalf("Algorithm(priv) = %v, want %v", got, AlgXWingMLDSA44)
	}

	// Seal & Open both directions (empty + non-empty payloads)
	rkp, err := CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	rpub, err := rkp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rid, _ := rkp.ID()

	for _, msg := range [][]byte{{}, []byte("Hello PQ xkeys!"), bytes.Repeat([]byte("A"), 8192)} {
		encrypted, err := kp.Seal(msg, rpub)
		if err != nil {
			t.Fatalf("Seal(len %d): %v", len(msg), err)
		}
		if len(encrypted) != xkv2MinLen+len(msg) {
			t.Fatalf("ciphertext len = %d, want %d", len(encrypted), xkv2MinLen+len(msg))
		}
		if !bytes.HasPrefix(encrypted, []byte(XKeyVersionV2)) {
			t.Fatalf("expected xkv2 prefix, got %q", encrypted[:4])
		}
		decrypted, err := rkp.Open(encrypted, pub)
		if err != nil {
			t.Fatalf("Open(len %d): %v", len(msg), err)
		}
		if !bytes.Equal(decrypted, msg) {
			t.Fatalf("Open mismatch: got %q, want %q", decrypted, msg)
		}

		// Reverse direction (auth callout response path)
		respCT, err := rkp.Seal(msg, pub)
		if err != nil {
			t.Fatalf("reverse Seal: %v", err)
		}
		respPT, err := kp.Open(respCT, rpub)
		if err != nil || !bytes.Equal(respPT, msg) {
			t.Fatalf("reverse Open mismatch: err=%v", err)
		}
	}

	// Sender authentication: wrong sender must fail!
	ct, err := kp.Seal([]byte("auth check"), rpub)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := CreateCurveKeys()
	otherPub, _ := other.PublicKey()
	if _, err := rkp.Open(ct, otherPub); !errors.Is(err, ErrCouldNotDecrypt) {
		t.Fatalf("Open with wrong sender = %v, want %v", err, ErrCouldNotDecrypt)
	}
	// Wrong recipient must fail!
	if _, err := other.Open(ct, pub); !errors.Is(err, ErrCouldNotDecrypt) {
		t.Fatalf("Open with wrong recipient = %v, want %v", err, ErrCouldNotDecrypt)
	}
	// Tampered ciphertext must fail!
	badCT := append([]byte(nil), ct...)
	badCT[len(badCT)-1] ^= 0xff
	if _, err := rkp.Open(badCT, pub); !errors.Is(err, ErrCouldNotDecrypt) {
		t.Fatalf("Open(tampered) = %v, want %v", err, ErrCouldNotDecrypt)
	}
	// Tampered enc must fail!
	badEnc := append([]byte(nil), ct...)
	badEnc[v2len+10] ^= 0x01
	if _, err := rkp.Open(badEnc, pub); !errors.Is(err, ErrCouldNotDecrypt) {
		t.Fatalf("Open(tampered enc) = %v, want %v", err, ErrCouldNotDecrypt)
	}
	// Truncated ciphertext must fail!
	if _, err := rkp.Open(ct[:xkv2MinLen-1], pub); !errors.Is(err, ErrInvalidEncrypted) {
		t.Fatalf("Open(truncated) = %v, want %v", err, ErrInvalidEncrypted)
	}
	// Hash ID rejected as recipient/sender!
	if _, err := kp.Seal([]byte("hi"), rid); !errors.Is(err, ErrInvalidRecipient) {
		t.Fatalf("Seal(ID) = %v, want %v", err, ErrInvalidRecipient)
	}
	if _, err := rkp.Open(ct, id); !errors.Is(err, ErrInvalidSender) {
		t.Fatalf("Open(ID) = %v, want %v", err, ErrInvalidSender)
	}
	// Custom entropy reader rejected on xkv2 SealWithRand!
	if _, err := kp.SealWithRand([]byte("hi"), rpub, bytes.NewReader(make([]byte, 64))); !errors.Is(err, ErrCustomEntropyUnsupported) {
		t.Fatalf("SealWithRand(custom) = %v, want %v", err, ErrCustomEntropyUnsupported)
	}
}

func testCurveV1(t *testing.T, kp KeyPair) {
	t.Helper()

	// Check seed
	seed, err := kp.Seed()
	if err != nil {
		t.Fatalf("Unexpected error retrieving seed: %v", err)
	}
	alg, _, err := Decode(PrefixByteSeed, seed)
	if err != nil {
		t.Fatalf("Expected a proper seed string, got %s with err: %v", seed, err)
	}
	if alg != AlgX25519 {
		t.Fatalf("Expected AlgX25519, got %v", alg)
	}
	if pb, salg, _, err := DecodeSeed(seed); err != nil || pb != PrefixByteCurve || salg != AlgX25519 {
		t.Fatalf("Expected a proper seed string, got %s", seed)
	}
	if kp.Algorithm() != AlgX25519 || kp.Algorithm() == AlgEd25519 || kp.Algorithm().String() != "x25519" {
		t.Fatalf("Expected Algorithm() = AlgX25519 (\"x25519\"), got %v (%q)", kp.Algorithm(), kp.Algorithm().String())
	}

	// Check public key
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Received an error retrieving public key: %v", err)
	}
	if pub[0] != 'X' {
		t.Fatalf("Expected a prefix of 'X' but got %c", pub[0])
	}
	if !IsValidPublicCurveKey(pub) {
		t.Fatalf("Not a valid public curve key")
	}
	id, err := kp.ID()
	if err != nil {
		t.Fatalf("Received an error retrieving ID: %v", err)
	}
	if id != pub {
		t.Fatalf("Expected curve ID %q to equal public key %q", id, pub)
	}

	// Check private key
	private, err := kp.PrivateKey()
	if err != nil {
		t.Fatalf("Received an error retrieving private key: %v", err)
	}
	if private[0] != 'P' {
		t.Fatalf("Expected a prefix of 'P' but got %v", private[0])
	}

	// Seal
	rkp, _ := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	rpub, _ := rkp.PublicKey()

	msg := []byte("Hello xkeys!")
	encrypted, err := kp.Seal(msg, rpub)
	if err != nil {
		t.Fatalf("Received an error on Seal: %v", err)
	}

	decrypted, err := rkp.Open(encrypted, pub)
	if err != nil {
		t.Fatalf("Received an error on Open: %v", err)
	}
	if !bytes.Equal(decrypted, msg) {
		t.Fatalf("Expected %q to be %q", decrypted, msg)
	}
}

func TestCurveFromCreateCurveKeys(t *testing.T) {
	kp, err := CreateCurveKeys()
	if err != nil {
		t.Fatalf("Expected nil error on CreateCurveKeys, received %v", err)
	}
	if kp == nil {
		t.Fatal("Expected a non-nil curve key pair")
	}
	testCurveV2(t, kp)
}

func TestCurveFromCreatePair(t *testing.T) {
	kp, err := CreatePair(PrefixByteCurve)
	if err != nil {
		t.Fatalf("Expected nil error on CreatePair, received %v", err)
	}
	if kp == nil {
		t.Fatal("Expected a non-nil curve key pair")
	}
	testCurveV2(t, kp)
}

func TestCurveX25519Explicit(t *testing.T) {
	kp, err := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatalf("CreatePairWithAlg(Curve, X25519): %v", err)
	}
	testCurveV1(t, kp)
}

func TestCurveFromSeed(t *testing.T) {
	for _, alg := range []Alg{AlgX25519, AlgXWingMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			kp, err := CreatePairWithAlg(PrefixByteCurve, alg)
			if err != nil {
				t.Fatal(err)
			}
			seed, _ := kp.Seed()

			nkp, err := FromCurveSeed(seed)
			if err != nil {
				t.Fatalf("Unexpected error deriving curve keypair: %v", err)
			}
			if !bytes.Equal(kp.(*ckp).seed[:], nkp.(*ckp).seed[:]) || kp.Algorithm() != nkp.Algorithm() {
				t.Fatal("Expected the curve pairs to be equal")
			}
			if alg == AlgX25519 {
				if !reflect.DeepEqual(kp.(*ckp).seed, nkp.(*ckp).seed) {
					t.Fatal("seed mismatch")
				}
				testCurveV1(t, nkp)
			} else {
				testCurveV2(t, nkp)
			}
		})
	}
}

func TestCurveCrossAlgorithmRejected(t *testing.T) {
	v1KP, err := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatal(err)
	}
	v2KP, err := CreatePairWithAlg(PrefixByteCurve, AlgXWingMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	v1Pub, _ := v1KP.PublicKey()
	v2Pub, _ := v2KP.PublicKey()

	// Cross-algorithm Seal must fail closed.
	if _, err := v2KP.Seal([]byte("hello"), v1Pub); !errors.Is(err, ErrInvalidRecipient) {
		t.Fatalf("v2.Seal(v1Pub) = %v, want %v", err, ErrInvalidRecipient)
	}
	if _, err := v1KP.Seal([]byte("hello"), v2Pub); !errors.Is(err, ErrInvalidRecipient) {
		t.Fatalf("v1.Seal(v2Pub) = %v, want %v", err, ErrInvalidRecipient)
	}

	// Cross-version Open must return ErrInvalidEncVersion.
	ct1, err := v1KP.Seal([]byte("hello"), v1Pub)
	if err != nil {
		t.Fatal(err)
	}
	ct2, err := v2KP.Seal([]byte("hello"), v2Pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v2KP.Open(ct1, v2Pub); !errors.Is(err, ErrInvalidEncVersion) {
		t.Fatalf("v2.Open(xkv1) = %v, want %v", err, ErrInvalidEncVersion)
	}
	if _, err := v1KP.Open(ct2, v1Pub); !errors.Is(err, ErrInvalidEncVersion) {
		t.Fatalf("v1.Open(xkv2) = %v, want %v", err, ErrInvalidEncVersion)
	}
}

// Verify repaired xkv1 (crypto/ecdh + HSalsa20 + box.*AfterPrecomputation) is
// bit-for-bit wire-compatible with golang.org/x/crypto/nacl/box.
func TestCurveV1WireCompatibilityWithNaClBox(t *testing.T) {
	senderSeed := bytes.Repeat([]byte{0x11}, curveKeyLen)
	recipSeed := bytes.Repeat([]byte{0x22}, curveKeyLen)
	nonce := bytes.Repeat([]byte{0x33}, curveNonceLen)
	msg := []byte("wire-compatible xkv1 payload")

	senderKP, err := FromRawSeed(PrefixByteCurve, AlgX25519, senderSeed)
	if err != nil {
		t.Fatal(err)
	}
	recipKP, err := FromRawSeed(PrefixByteCurve, AlgX25519, recipSeed)
	if err != nil {
		t.Fatal(err)
	}
	senderPub, _ := senderKP.PublicKey()
	recipPub, _ := recipKP.PublicKey()

	// Reference NaCl box encryption.
	var sPriv, rPriv, sPub, rPub [32]byte
	var nonceArr [24]byte
	copy(sPriv[:], senderSeed)
	copy(rPriv[:], recipSeed)
	copy(nonceArr[:], nonce)
	curve25519.ScalarBaseMult(&sPub, &sPriv)
	curve25519.ScalarBaseMult(&rPub, &rPriv)
	var prefix [vlen + curveNonceLen]byte
	copy(prefix[:vlen], XKeyVersionV1)
	copy(prefix[vlen:], nonce)
	wantCT := box.Seal(prefix[:], msg, &nonceArr, &rPub, &sPriv)

	gotCT, err := senderKP.SealWithRand(msg, recipPub, bytes.NewReader(nonce))
	if err != nil {
		t.Fatalf("SealWithRand: %v", err)
	}
	if !bytes.Equal(gotCT, wantCT) {
		t.Fatalf("xkv1 ciphertext mismatch vs nacl/box")
	}

	// Open reference NaCl box ciphertext.
	gotPT, err := recipKP.Open(wantCT, senderPub)
	if err != nil || !bytes.Equal(gotPT, msg) {
		t.Fatalf("Open(nacl/box) = (%q, %v), want (%q, nil)", gotPT, err, msg)
	}
}

func TestCurveFromKeyPair(t *testing.T) {
	for _, alg := range []Alg{AlgX25519, AlgXWingMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			kp, _ := CreatePairWithAlg(PrefixByteCurve, alg)
			if _, err := kp.Sign([]byte("hello")); !errors.Is(err, ErrInvalidCurveKeyOperation) {
				t.Fatalf("Expected %v but got %v", ErrInvalidCurveKeyOperation, err)
			}
			if err := kp.Verify([]byte("hello"), []byte("bad")); !errors.Is(err, ErrInvalidCurveKeyOperation) {
				t.Fatalf("Expected %v but got %v", ErrInvalidCurveKeyOperation, err)
			}
		})
	}
}

func TestCurvePublic(t *testing.T) {
	for _, alg := range []Alg{AlgX25519, AlgXWingMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			kp, _ := CreatePairWithAlg(PrefixByteCurve, alg)
			pk, err := kp.PublicKey()
			if err != nil {
				t.Fatalf("Unexpected public key error: %v", err)
			}
			pub, err := FromPublicKey(pk)
			if err != nil {
				t.Fatalf("Unexpected error when creating public key: %v", err)
			}
			if _, err := pub.Open([]byte("hello"), "bad"); !errors.Is(err, ErrCannotOpen) {
				t.Fatalf("Expected %v but got %v", ErrCannotOpen, err)
			}
			if _, err := pub.Seal([]byte("hello"), "bad"); !errors.Is(err, ErrCannotSeal) {
				t.Fatalf("Expected %v but got %v", ErrCannotSeal, err)
			}
			if _, err := pub.SealWithRand([]byte("hello"), "bad", nil); !errors.Is(err, ErrCannotSeal) {
				t.Fatalf("Expected %v but got %v", ErrCannotSeal, err)
			}
		})
	}
}

// Seal and Open must reject low-order Curve25519 keys (including the all-zero key).
func TestCurveRejectsLowOrderX25519Keys(t *testing.T) {
	kp, _ := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	rkp, _ := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	rpub, _ := rkp.PublicKey()

	msg := []byte("Empty public better not work!")
	encrypted, err := kp.Seal(msg, rpub)
	if err != nil {
		t.Fatalf("Received an error on Seal: %v", err)
	}

	lowOrderPoints := [][32]byte{
		{},
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
		{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	}
	for i, pt := range lowOrderPoints {
		epub, _ := Encode(PrefixByteCurve, AlgX25519, pt[:])
		if _, err := kp.Seal(msg, string(epub)); !errors.Is(err, ErrInvalidRecipient) {
			t.Fatalf("low-order point %d: Seal err = %v, want %v", i, err, ErrInvalidRecipient)
		}
		if _, err := rkp.Open(encrypted, string(epub)); !errors.Is(err, ErrInvalidSender) {
			t.Fatalf("low-order point %d: Open err = %v, want %v", i, err, ErrInvalidSender)
		}
	}
}

// Seal and Open must reject curve keys of the wrong length instead of panicking.
func TestCurveRejectsWrongLengthKeys(t *testing.T) {
	kp, err := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatalf("Unexpected error creating curve keys: %v", err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Unexpected error retrieving public key: %v", err)
	}
	seed, err := kp.Seed()
	if err != nil {
		t.Fatalf("Unexpected error retrieving seed: %v", err)
	}
	msg := []byte("Hello xkeys!")
	encrypted, err := kp.Seal(msg, pub)
	if err != nil {
		t.Fatalf("Unexpected error on Seal: %v", err)
	}

	keys := []struct {
		name string
		key  string
	}{
		{"58 characters", strings.Repeat("A", 58)},
		{"60 characters", strings.Repeat("A", 60)},
		{"61 characters", strings.Repeat("A", 61)},
		{"63 characters", strings.Repeat("A", 63)},
		{"64 characters", strings.Repeat("A", 64)},
		{"100 characters", strings.Repeat("A", 100)},
		{"seed", string(seed)},
		{"public key with two extra characters", pub + "AA"},
	}
	for _, tc := range keys {
		t.Run(tc.name, func(t *testing.T) {
			var dest [curveKeyLen]byte
			if err := decodePubCurveKey(tc.key, dest[:]); err == nil {
				t.Fatalf("Expected an error from decodePubCurveKey")
			}
			if _, err := kp.Seal(msg, tc.key); err != ErrInvalidRecipient {
				t.Fatalf("Expected %v from Seal but got %v", ErrInvalidRecipient, err)
			}
			if _, err := kp.Open(encrypted, tc.key); err != ErrInvalidSender {
				t.Fatalf("Expected %v from Open but got %v", ErrInvalidSender, err)
			}
		})
	}
}

// Legacy X25519 curve public keys keep the decoding leniency for line breaks.
func TestCurveKeysWithIgnoredCharacters(t *testing.T) {
	kp, err := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatalf("Unexpected error creating curve keys: %v", err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Unexpected error retrieving public key: %v", err)
	}
	rkp, err := CreatePairWithAlg(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatalf("Unexpected error creating curve keys: %v", err)
	}
	rpub, err := rkp.PublicKey()
	if err != nil {
		t.Fatalf("Unexpected error retrieving public key: %v", err)
	}

	keys := []struct {
		name  string
		amend func(string) string
	}{
		{"trailing newline", func(k string) string { return k + "\n" }},
		{"trailing CRLF", func(k string) string { return k + "\r\n" }},
		{"newline inside", func(k string) string { return k[:28] + "\n" + k[28:] }},
	}
	for _, tc := range keys {
		t.Run(tc.name, func(t *testing.T) {
			msg := []byte("Hello xkeys!")
			encrypted, err := kp.Seal(msg, tc.amend(rpub))
			if err != nil {
				t.Fatalf("Unexpected error on Seal: %v", err)
			}
			decrypted, err := rkp.Open(encrypted, tc.amend(pub))
			if err != nil {
				t.Fatalf("Unexpected error on Open: %v", err)
			}
			if !bytes.Equal(decrypted, msg) {
				t.Fatalf("Expected %q to be %q", decrypted, msg)
			}
		})
	}
}

func BenchmarkXKeySealOpen(b *testing.B) {
	msg := make([]byte, 1024)
	rand.Read(msg)
	for _, alg := range []Alg{AlgX25519, AlgXWingMLDSA44} {
		sender, err := CreatePairWithAlg(PrefixByteCurve, alg)
		if err != nil {
			b.Fatal(err)
		}
		recip, err := CreatePairWithAlg(PrefixByteCurve, alg)
		if err != nil {
			b.Fatal(err)
		}
		senderPub, _ := sender.PublicKey()
		recipPub, _ := recip.PublicKey()

		b.Run("Seal/"+alg.String(), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := sender.Seal(msg, recipPub); err != nil {
					b.Fatal(err)
				}
			}
		})

		ct, err := sender.Seal(msg, recipPub)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Open/"+alg.String(), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := recip.Open(ct, senderPub); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
