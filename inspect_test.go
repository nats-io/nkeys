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
	"strings"
	"testing"
)

func TestInspect(t *testing.T) {
	roles := []PrefixByte{PrefixByteUser, PrefixByteAccount, PrefixByteServer, PrefixByteCluster, PrefixByteOperator}
	type tc struct {
		role PrefixByte
		alg  Alg
	}
	var cases []tc
	for _, r := range roles {
		for _, a := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
			cases = append(cases, tc{r, a})
		}
	}
	cases = append(cases, tc{PrefixByteCurve, AlgX25519}, tc{PrefixByteCurve, AlgXWingMLDSA44})

	check := func(t *testing.T, src string, want Info, wantID bool) {
		t.Helper()
		got, err := Inspect(src)
		if err != nil {
			t.Fatalf("inspect: %v", err)
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if got.IsID() != wantID {
			t.Fatalf("IsID got %v, want %v", got.IsID(), wantID)
		}
		wantPQ := want.Alg != AlgEd25519 && want.Alg != AlgX25519
		if got.IsPostQuantum() != wantPQ {
			t.Fatalf("IsPostQuantum got %v, want %v", got.IsPostQuantum(), wantPQ)
		}
	}

	for _, c := range cases {
		t.Run(c.role.String()+"/"+c.alg.String(), func(t *testing.T) {
			kp, err := CreatePairWithAlg(c.role, c.alg)
			if err != nil {
				t.Fatal(err)
			}
			classical := c.alg == AlgEd25519 || c.alg == AlgX25519

			seed, _ := kp.Seed()
			check(t, string(seed), Info{KindSeed, c.role, c.alg}, false)

			pk, _ := kp.PublicKey()
			check(t, pk, Info{KindPublic, c.role, c.alg}, classical)
			// whitespace from files is tolerated
			check(t, " "+pk+"\r\n", Info{KindPublic, c.role, c.alg}, classical)

			id, _ := kp.ID()
			if classical {
				check(t, id, Info{KindPublic, c.role, c.alg}, true)
			} else {
				check(t, id, Info{KindID, c.role, c.alg}, true)
			}

			priv, _ := kp.PrivateKey()
			check(t, string(priv), Info{KindPrivate, PrefixByteUnknown, c.alg}, false)
		})
	}
}

func TestInspectInvalid(t *testing.T) {
	kp, _ := CreatePairWithAlg(PrefixByteUser, AlgMLDSA44)
	pk, _ := kp.PublicKey()
	id, _ := kp.ID()

	// public key header with an id-sized payload but no id bit
	shortPub, err := EncodeWithAlg(PrefixByteUser, AlgMLDSA44, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	shortPriv, err := EncodeWithAlg(PrefixBytePrivate, AlgMLDSA44, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	idHdr, err := encodeHeader(PrefixByteUser, AlgMLDSA44, true)
	if err != nil {
		t.Fatal(err)
	}
	shortID := encodeRaw(idHdr, make([]byte, 16))
	// seed prefix followed by an undefined header
	badSeed := encodeRaw([]byte{byte(PrefixByteSeed), 0x01}, make([]byte, seedLen))
	// low 3 bits of the lead byte are neither classical nor post-quantum
	badHeader := encodeRaw([]byte{byte(PrefixByteUser) | 0x01}, make([]byte, 32))
	// flip one payload character so the checksum no longer matches
	flip := byte('A')
	if pk[20] == 'A' {
		flip = 'B'
	}
	corrupt := pk[:20] + string(flip) + pk[21:]

	for name, src := range map[string]string{
		"empty":           "",
		"whitespace only": " \t\r\n ",
		"oversized":       strings.Repeat("A", maxEncodedKeyLen+1),
		"garbage":         "not a key",
		"bad checksum":    corrupt,
		"interior ws":     id[:10] + "\n" + id[10:],
		"short public":    string(shortPub),
		"short private":   string(shortPriv),
		"short id":        string(shortID),
		"bad seed":        string(badSeed),
		"bad header":      string(badHeader),
	} {
		t.Run(name, func(t *testing.T) {
			info, err := Inspect(src)
			if err == nil {
				t.Fatalf("expected error, got %+v", info)
			}
			if info != unknownInfo {
				t.Fatalf("expected unknownInfo %+v, got %+v", unknownInfo, info)
			}
		})
	}
}

func TestKindString(t *testing.T) {
	for k, want := range map[Kind]string{
		KindUnknown: "unknown",
		KindPublic:  "public",
		KindID:      "id",
		KindSeed:    "seed",
		KindPrivate: "private",
		Kind(99):    "unknown",
	} {
		if got := k.String(); got != want {
			t.Fatalf("Kind(%d): got %q, want %q", k, got, want)
		}
	}
}

func TestAlgIsPostQuantum(t *testing.T) {
	for a, want := range map[Alg]bool{
		AlgEd25519:      false,
		AlgX25519:       false,
		AlgMLDSA44:      true,
		AlgMLDSA65:      true,
		AlgMLDSA87:      true,
		AlgXWingMLDSA44: true,
		AlgUnknown:      false,
	} {
		if got := a.IsPostQuantum(); got != want {
			t.Fatalf("%s: got %v, want %v", a, got, want)
		}
	}
}
