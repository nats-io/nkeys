// Copyright 2026 The NATS Authors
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
	"errors"
	"slices"
	"strings"
	"testing"
)

// allAlgs returns every Alg value nkeys defines (any value String() knows),
// plus AlgUnknown, so a newly added Alg is covered without editing this test.
func allAlgs() []Alg {
	var out []Alg
	for i := 0; i < 256; i++ {
		if a := Alg(i); a.String() != AlgUnknown.String() {
			out = append(out, a)
		}
	}
	return append(out, AlgUnknown)
}

func TestAllAlgsFindsDefinedAlgorithms(t *testing.T) {
	want := []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgX25519, AlgXWingMLDSA44, AlgUnknown}
	if got := allAlgs(); !slices.Equal(got, want) {
		t.Fatalf("allAlgs() = %v, want %v", got, want)
	}
}

func TestSignatureAlgorithmsList(t *testing.T) {
	want := []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}
	if got := SignatureAlgorithms(); !slices.Equal(got, want) {
		t.Fatalf("SignatureAlgorithms() = %v, want %v", got, want)
	}
	// callers cannot modify the package list
	got := SignatureAlgorithms()
	got[0] = AlgUnknown
	if SignatureAlgorithms()[0] != AlgEd25519 {
		t.Fatal("SignatureAlgorithms() returned the package slice, not a copy")
	}
}

func TestCanVerifyMatchesList(t *testing.T) {
	for _, a := range allAlgs() {
		if a.CanVerify() != slices.Contains(SignatureAlgorithms(), a) {
			t.Fatalf("%v: CanVerify() = %v, disagrees with SignatureAlgorithms()", a, a.CanVerify())
		}
	}
	for _, a := range []Alg{AlgX25519, AlgXWingMLDSA44, AlgUnknown} {
		if a.CanVerify() {
			t.Fatalf("%v: CanVerify() = true, want false", a)
		}
	}
}

// TestCanVerifyMatchesKeys checks the list against what keys actually do: every
// listed algorithm signs and verifies, every other creatable algorithm refuses.
func TestCanVerifyMatchesKeys(t *testing.T) {
	msg := []byte("nkeys signature algorithms")
	for _, a := range allAlgs() {
		if a == AlgUnknown {
			continue
		}
		prefix := PrefixByteAccount
		if a == AlgX25519 || a == AlgXWingMLDSA44 {
			prefix = PrefixByteCurve
		}
		kp, err := CreatePair(prefix, a)
		if err != nil {
			t.Fatalf("%v: create: %v", a, err)
		}
		sig, serr := kp.Sign(msg)
		if a.CanVerify() {
			if serr != nil {
				t.Fatalf("%v: listed but Sign failed: %v", a, serr)
			}
			pub, err := kp.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			pk, err := FromPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			if err := pk.Verify(msg, sig); err != nil {
				t.Fatalf("%v: listed but Verify failed: %v", a, err)
			}
		} else {
			if serr == nil {
				t.Fatalf("%v: not listed but Sign succeeded", a)
			}
			if err := kp.Verify(msg, []byte("x")); err == nil {
				t.Fatalf("%v: not listed but Verify succeeded", a)
			}
		}
	}
}

func TestParseAlg(t *testing.T) {
	for _, a := range allAlgs() {
		if a == AlgUnknown {
			if got, err := ParseAlg(a.String()); !errors.Is(err, ErrInvalidAlgorithm) || got != AlgUnknown {
				t.Fatalf("ParseAlg(%q) = (%v, %v), want (%v, %v)", a.String(), got, err, AlgUnknown, ErrInvalidAlgorithm)
			}
			continue
		}
		for _, input := range []string{a.String(), strings.ToUpper(a.String()), "  " + a.String() + "\t"} {
			got, err := ParseAlg(input)
			if err != nil || got != a {
				t.Fatalf("ParseAlg(%q) = (%v, %v), want (%v, nil)", input, got, err, a)
			}
		}
	}
	// every spelling in use parses to the same Alg
	for in, want := range map[string]Alg{
		"Ed25519": AlgEd25519, "ed25519": AlgEd25519,
		"ML-DSA-44": AlgMLDSA44, "ml-dsa-44": AlgMLDSA44, "mldsa44": AlgMLDSA44, "ML_DSA_44": AlgMLDSA44,
		"ML-DSA-65": AlgMLDSA65, "mldsa65": AlgMLDSA65,
		"ML-DSA-87": AlgMLDSA87, "mldsa87": AlgMLDSA87,
		"X25519": AlgX25519, "x25519": AlgX25519,
		"X-Wing+ML-DSA-44": AlgXWingMLDSA44, "X-Wing + ML-DSA-44": AlgXWingMLDSA44, "xwing-ml-dsa-44": AlgXWingMLDSA44,
		"X-Wing": AlgXWingMLDSA44, "x-wing": AlgXWingMLDSA44, "xwing": AlgXWingMLDSA44,
	} {
		if got, err := ParseAlg(in); err != nil || got != want {
			t.Fatalf("ParseAlg(%q) = (%v, %v), want (%v, nil)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", " ", "unknown", "ed25519-nkey", "mldsa", "rsa", "xwingmldsa65"} {
		if got, err := ParseAlg(bad); !errors.Is(err, ErrInvalidAlgorithm) || got != AlgUnknown {
			t.Fatalf("ParseAlg(%q) = (%v, %v), want (%v, %v)", bad, got, err, AlgUnknown, ErrInvalidAlgorithm)
		}
	}
}
