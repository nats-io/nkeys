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
	"slices"
	"testing"
)

// allAlgs returns every Alg value nkeys defines (any value String() knows),
// plus AlgUnknown, so a newly added Alg is covered without editing this test.
func allAlgs() []Alg {
	var out []Alg
	for i := 0; i < int(AlgUnknown); i++ {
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
		kp, err := CreatePairWithAlg(prefix, a)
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
