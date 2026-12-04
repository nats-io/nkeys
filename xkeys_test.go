// Copyright 2022-2023 The NATS Authors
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
	"reflect"
	"strings"
	"testing"
)

func testCurve(t *testing.T, kp KeyPair) {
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
	rkp, _ := CreateCurveKeys()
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
	testCurve(t, kp)
}

func TestCurveFromCreatePair(t *testing.T) {
	kp, err := CreatePair(PrefixByteCurve)
	if err != nil {
		t.Fatalf("Expected nil error on CreatePair, received %v", err)
	}
	if kp == nil {
		t.Fatal("Expected a non-nil curve key pair")
	}
	testCurve(t, kp)
}

func TestCurveFromSeed(t *testing.T) {
	kp, _ := CreateCurveKeys()
	seed, _ := kp.Seed()

	nkp, err := FromCurveSeed(seed)
	if err != nil {
		t.Fatalf("Unexpected error deriving curve keypair: %v", err)
	}
	if !reflect.DeepEqual(kp.(*ckp), nkp.(*ckp)) {
		t.Fatal("Expected the curve pairs to be equal")
	}
	testCurve(t, nkp)
}

func TestCurveFromKeyPair(t *testing.T) {
	kp, _ := CreatePair(PrefixByteCurve)
	_, err := kp.Sign([]byte("hello"))
	if err == nil {
		t.Fatal("Expected sign to fail as it non supported operation")
	}
	if err != ErrInvalidCurveKeyOperation {
		t.Fatalf("Expected %v but got %v", ErrInvalidCurveKeyOperation, err)
	}
	err = kp.Verify([]byte("hello"), []byte("bad"))
	if err == nil {
		t.Fatal("Expected verify to fail as it is unsupported operation")
	}
	if err != ErrInvalidCurveKeyOperation {
		t.Fatalf("Expected %v but got %v", ErrInvalidCurveKeyOperation, err)
	}
}

func TestCurvePublic(t *testing.T) {
	kp, _ := CreatePair(PrefixByteCurve)
	_, err := kp.Sign([]byte("hello"))
	if err == nil {
		t.Fatal("Expected sign to fail as it non supported operation")
	}
	pk, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Unexpected public key error: %v", err)
	}
	pub, err := FromPublicKey(pk)
	if err != nil {
		t.Fatalf("Unexpected error when creating public key: %v", err)
	}
	_, err = pub.Open([]byte("hello"), "bad")
	if err != ErrCannotOpen {
		t.Fatalf("Expected %v but got %v", ErrCannotOpen, err)
	}
	_, err = pub.Seal([]byte("hello"), "bad")
	if err != ErrCannotSeal {
		t.Fatalf("Expected %v but got %v", ErrCannotSeal, err)
	}
	_, err = pub.SealWithRand([]byte("hello"), "bad", nil)
	if err != ErrCannotSeal {
		t.Fatalf("Expected %v but got %v", ErrCannotSeal, err)
	}
}

func TestCurvePublicEmptyBug(t *testing.T) {
	kp, _ := CreateCurveKeys()
	pub, _ := kp.PublicKey()

	rkp, _ := CreateCurveKeys()
	rpub, _ := rkp.PublicKey()

	msg := []byte("Empty public better not work!")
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
	// Check an empty pub key.
	var empty [curveKeyLen]byte
	epub, _ := Encode(PrefixByteCurve, AlgX25519, empty[:])

	_, err = rkp.Open(encrypted, string(epub))
	if err == nil {
		t.Fatalf("Expected a failure with empty pub key")
	}
}

// Seal and Open must reject curve keys of the wrong length instead of panicking.
func TestCurveRejectsWrongLengthKeys(t *testing.T) {
	kp, err := CreateCurveKeys()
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

// Curve public keys keep the decoding leniency of encoding/base32: line breaks
// anywhere in the key are ignored.
func TestCurveKeysWithIgnoredCharacters(t *testing.T) {
	kp, err := CreateCurveKeys()
	if err != nil {
		t.Fatalf("Unexpected error creating curve keys: %v", err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatalf("Unexpected error retrieving public key: %v", err)
	}
	rkp, err := CreateCurveKeys()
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
