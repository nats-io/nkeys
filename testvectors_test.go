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
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "regenerate testvectors/nkeys_pq_vectors.json")

type testVectorFile struct {
	Version     string        `json:"version"`
	Description string        `json:"description"`
	Vectors     []keyVector   `json:"vectors"`
	Invalid     []invalidCase `json:"invalid"`
}

type keyVector struct {
	Name          string `json:"name"`
	Role          string `json:"role"`
	PrefixByte    byte   `json:"prefix_byte"`
	Alg           string `json:"alg"`
	AlgCode       byte   `json:"alg_code"`
	RawSeedHex    string `json:"raw_seed_hex"`
	Seed          string `json:"seed"`
	RawPubKeyHex  string `json:"raw_public_key_hex"`
	PublicKey     string `json:"public_key"`
	IDHeaderHex   string `json:"id_header_hex"`
	IDDigestHex   string `json:"id_digest_hex"`
	ID            string `json:"id"`
	PrivateKey    string `json:"private_key"`
	PublicKeyPEM  string `json:"public_key_pem"`
	PrivateKeyPEM string `json:"private_key_pem"`
	MessageHex    string `json:"message_hex,omitempty"`
	SignatureMode string `json:"signature_mode,omitempty"`
	SignatureHex  string `json:"signature_hex,omitempty"`
}

type invalidCase struct {
	Name        string `json:"name"`
	Input       string `json:"input"`
	Kind        string `json:"kind"` // "seed", "public_key", "id"
	ExpectError string `json:"expect_error,omitempty"`
	Comment     string `json:"comment"`
}

func buildTestVectors(t *testing.T) testVectorFile {
	t.Helper()

	msg := []byte("NATS post-quantum nkeys test vector")
	msgHex := hex.EncodeToString(msg)

	specs := []struct {
		name    string
		prefix  PrefixByte
		alg     Alg
		seedHex string
	}{
		{
			name:    "ed25519-user-rfc8032",
			prefix:  PrefixByteUser,
			alg:     AlgEd25519,
			seedHex: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		},
		{
			name:    "ml-dsa-44-operator",
			prefix:  PrefixByteOperator,
			alg:     AlgMLDSA44,
			seedHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		},
		{
			name:    "ml-dsa-44-account",
			prefix:  PrefixByteAccount,
			alg:     AlgMLDSA44,
			seedHex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		},
		{
			name:    "ml-dsa-44-user",
			prefix:  PrefixByteUser,
			alg:     AlgMLDSA44,
			seedHex: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
		},
		{
			name:    "ml-dsa-44-server",
			prefix:  PrefixByteServer,
			alg:     AlgMLDSA44,
			seedHex: "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
		},
		{
			name:    "ml-dsa-44-cluster",
			prefix:  PrefixByteCluster,
			alg:     AlgMLDSA44,
			seedHex: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
		},
		{
			name:    "ml-dsa-65-account",
			prefix:  PrefixByteAccount,
			alg:     AlgMLDSA65,
			seedHex: "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
		},
		{
			name:    "ml-dsa-87-operator",
			prefix:  PrefixByteOperator,
			alg:     AlgMLDSA87,
			seedHex: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
		},
		{
			name:    "x25519-curve",
			prefix:  PrefixByteCurve,
			alg:     AlgX25519,
			seedHex: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
		},
		{
			name:    "xwing-ml-dsa-44-curve",
			prefix:  PrefixByteCurve,
			alg:     AlgXWingMLDSA44,
			seedHex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
		},
	}

	vf := testVectorFile{
		Version:     Version,
		Description: "Cross-language test vectors for NATS NKeys (<Role>PQ<Param> ML-DSA-44/65/87, Ed25519, X25519, and X-Wing + ML-DSA-44 XKeys). Signing vectors use deterministic empty-context ML-DSA/Ed25519 KATs; runtime kp.Sign() uses hedged ML-DSA signing with an empty context.",
	}

	var firstPQID, firstPQPub, firstPQSeed string
	for _, s := range specs {
		rawSeed, err := hex.DecodeString(s.seedHex)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := FromRawSeed(s.prefix, s.alg, rawSeed)
		if err != nil {
			t.Fatal(err)
		}
		seed, err := kp.Seed()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := kp.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		id, err := kp.ID()
		if err != nil {
			t.Fatal(err)
		}
		priv, err := kp.PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		var pubPEM, privPEM []byte
		if s.alg != AlgXWingMLDSA44 {
			pubPEM, err = PublicKeyPEM(kp)
			if err != nil {
				t.Fatal(err)
			}
			privPEM, err = PrivateKeyPEM(kp)
			if err != nil {
				t.Fatal(err)
			}
		}
		_, rawPub, err := Decode(s.prefix, []byte(pub))
		if err != nil {
			t.Fatal(err)
		}
		rawIDEnv, err := decode([]byte(id))
		if err != nil {
			t.Fatal(err)
		}
		idHdrLen := 1
		if s.alg.isMLDSA() || s.alg == AlgXWingMLDSA44 {
			idHdrLen = 3
		}

		v := keyVector{
			Name:          s.name,
			Role:          s.prefix.String(),
			PrefixByte:    byte(s.prefix),
			Alg:           s.alg.String(),
			AlgCode:       byte(s.alg),
			RawSeedHex:    s.seedHex,
			Seed:          string(seed),
			RawPubKeyHex:  hex.EncodeToString(rawPub),
			PublicKey:     pub,
			IDHeaderHex:   hex.EncodeToString(rawIDEnv[:idHdrLen]),
			IDDigestHex:   hex.EncodeToString(rawIDEnv[idHdrLen:]),
			ID:            id,
			PrivateKey:    string(priv),
			PublicKeyPEM:  string(pubPEM),
			PrivateKeyPEM: string(privPEM),
		}

		if s.prefix != PrefixByteCurve {
			v.MessageHex = msgHex
			v.SignatureMode = "deterministic-kat"
			if s.alg == AlgEd25519 {
				sig := ed25519.Sign(ed25519.NewKeyFromSeed(rawSeed), msg)
				v.SignatureHex = hex.EncodeToString(sig)
			} else {
				params, err := s.alg.mldsaParams()
				if err != nil {
					t.Fatal(err)
				}
				sk, err := mldsa.NewPrivateKey(params, rawSeed)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := sk.SignDeterministic(msg, nil)
				if err != nil {
					t.Fatal(err)
				}
				v.SignatureHex = hex.EncodeToString(sig)
			}
		}

		if s.name == "ml-dsa-44-user" {
			firstPQID = id
			firstPQPub = pub
			firstPQSeed = string(seed)
		}
		vf.Vectors = append(vf.Vectors, v)
	}

	zeros32 := make([]byte, 32)
	const b32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	// Valid Base32 alphabet bad CRC on an ML-DSA-44 ID.
	badCRCBytes := []byte(firstPQID)
	badCRCBytes[len(badCRCBytes)-2] = b32Alphabet[(strings.IndexByte(b32Alphabet, badCRCBytes[len(badCRCBytes)-2])+1)%32]

	// Non-zero trailing Base32 pad bit on 60-char ML-DSA-44 ID (2 unused trailing bits).
	nonCanonIDBytes := []byte(firstPQID)
	nonCanonIDBytes[len(nonCanonIDBytes)-1] = b32Alphabet[strings.IndexByte(b32Alphabet, nonCanonIDBytes[len(nonCanonIDBytes)-1])^1]

	// Non-zero trailing Base32 pad bit on 61-char PQ seed (1 unused trailing bit).
	nonCanonSeedBytes := []byte(firstPQSeed)
	nonCanonSeedBytes[len(nonCanonSeedBytes)-1] = b32Alphabet[strings.IndexByte(b32Alphabet, nonCanonSeedBytes[len(nonCanonSeedBytes)-1])^1]

	// Unassigned low-3-bit band in byte 0 (role | 4).
	unknownBand := string(encodeRaw([]byte{byte(PrefixByteUser) | 4}, zeros32))

	// Dirty reserved low 3 bits in PQ header byte 2.
	dirtyPQHdr := string(encodeRaw([]byte{
		byte(PrefixByteUser) | pqLeadLow3,
		pqByte1Val | ((pqParamMLDSA44 >> 4) & 1),
		((pqParamMLDSA44 & 0x0F) << 4) | pqIDBit | 1,
	}, zeros32))

	// Dirty reserved bits in 4-byte PQ seed header byte 3.
	dirtySeedHdr := string(encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5),
		((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low,
		(pqParamMLDSA44 >> 1) & 0x0F,
		((pqParamMLDSA44 & 0x01) << 7) | 1,
	}, zeros32))

	// Curve key with ML-DSA PQ header.
	curveWithMLDSA := string(encodeRaw([]byte{
		byte(PrefixByteCurve) | pqLeadLow3,
		pqByte1Val | ((pqParamMLDSA44 >> 4) & 1),
		((pqParamMLDSA44 & 0x0F) << 4) | pqIDBit,
	}, zeros32))

	vf.Invalid = []invalidCase{
		{
			Name:        "pq-id-rejected-as-public-key",
			Input:       firstPQID,
			Kind:        "public_key",
			ExpectError: string(ErrKeyIDNotPublicKey),
			Comment:     "A post-quantum hash ID (isID=1) must be rejected by FromPublicKey and IsValidPublicKey",
		},
		{
			Name:    "pq-public-key-rejected-as-id",
			Input:   firstPQPub,
			Kind:    "id",
			Comment: "A full post-quantum public key (isID=0) must be rejected by IsValidID",
		},
		{
			Name:    "valid-alphabet-bad-crc",
			Input:   string(badCRCBytes),
			Kind:    "id",
			Comment: "Valid RFC 4648 Base32 alphabet string with corrupted CRC16 must be rejected",
		},
		{
			Name:    "non-canonical-trailing-pad-bits-id",
			Input:   string(nonCanonIDBytes),
			Kind:    "id",
			Comment: "Non-zero unused trailing Base32 pad bits in 60-char ML-DSA-44 ID must be rejected",
		},
		{
			Name:    "non-canonical-trailing-pad-bits-seed",
			Input:   string(nonCanonSeedBytes),
			Kind:    "seed",
			Comment: "Non-zero unused trailing Base32 pad bit in 61-char PQ seed must be rejected",
		},
		{
			Name:    "embedded-newline-id",
			Input:   firstPQID[:10] + "\n" + firstPQID[10:],
			Kind:    "id",
			Comment: "Embedded newline inside an ID must be rejected",
		},
		{
			Name:    "trailing-incomplete-base32-fragment",
			Input:   firstPQID + "A",
			Kind:    "id",
			Comment: "Trailing 1-character unpadded Base32 fragment must be rejected",
		},
		{
			Name:    "unassigned-header-band",
			Input:   unknownBand,
			Kind:    "public_key",
			Comment: "Unassigned low-3-bit band in byte 0 must be rejected",
		},
		{
			Name:    "dirty-pq-header-reserved-bits",
			Input:   dirtyPQHdr,
			Kind:    "id",
			Comment: "PQ header with non-zero reserved low 3 bits in byte 2 must be rejected",
		},
		{
			Name:    "dirty-pq-seed-reserved-bits",
			Input:   dirtySeedHdr,
			Kind:    "seed",
			Comment: "PQ 4-byte seed with non-zero reserved bits in byte 3 must be rejected",
		},
		{
			Name:    "curve-role-with-mldsa-header",
			Input:   curveWithMLDSA,
			Kind:    "id",
			Comment: "PrefixByteCurve with an ML-DSA header must be rejected",
		},
	}

	return vf
}

func TestCrossLanguageVectors(t *testing.T) {
	vecPath := filepath.Join("testvectors", "nkeys_pq_vectors.json")

	if *updateVectors {
		vf := buildTestVectors(t)
		data, err := json.MarshalIndent(vf, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		if err := os.MkdirAll(filepath.Dir(vecPath), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vecPath, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with -update-vectors to generate)", vecPath, err)
	}
	var vf testVectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatalf("unmarshal %s: %v", vecPath, err)
	}
	if len(vf.Vectors) != 10 {
		t.Fatalf("expected 10 vectors, got %d", len(vf.Vectors))
	}

	for _, v := range vf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			rawSeed, err := hex.DecodeString(v.RawSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			pre := PrefixByte(v.PrefixByte)
			alg := Alg(v.AlgCode)

			kp, err := FromRawSeed(pre, alg, rawSeed)
			if err != nil {
				t.Fatalf("FromRawSeed: %v", err)
			}
			seed, err := kp.Seed()
			if err != nil || string(seed) != v.Seed {
				t.Fatalf("Seed = %q, want %q (err %v)", seed, v.Seed, err)
			}
			pub, err := kp.PublicKey()
			if err != nil || pub != v.PublicKey {
				t.Fatalf("PublicKey mismatch (err %v)", err)
			}
			_, rawPub, err := Decode(pre, []byte(pub))
			if err != nil || hex.EncodeToString(rawPub) != v.RawPubKeyHex {
				t.Fatalf("RawPubKeyHex mismatch (err %v)", err)
			}
			id, err := kp.ID()
			if err != nil || id != v.ID {
				t.Fatalf("ID = %q, want %q (err %v)", id, v.ID, err)
			}
			priv, err := kp.PrivateKey()
			if err != nil || string(priv) != v.PrivateKey {
				t.Fatalf("PrivateKey mismatch (err %v)", err)
			}

			// Verify FromSeed matches.
			kpSeed, err := FromSeed([]byte(v.Seed))
			if err != nil {
				t.Fatalf("FromSeed: %v", err)
			}
			if kpSeed.Algorithm() != alg || kpSeed.Algorithm().String() != v.Alg {
				t.Fatalf("Algorithm() = %v (%q), want %v (%q)", kpSeed.Algorithm(), kpSeed.Algorithm().String(), alg, v.Alg)
			}
			if got := Prefix(v.PublicKey); got != pre {
				t.Fatalf("Prefix(pub) = %v, want %v", got, pre)
			}
			if got := Algorithm(v.PublicKey); got != alg {
				t.Fatalf("Algorithm(pub) = %v, want %v", got, alg)
			}
			if got := Prefix(v.ID); got != pre {
				t.Fatalf("Prefix(id) = %v, want %v", got, pre)
			}
			if got := Algorithm(v.ID); got != alg {
				t.Fatalf("Algorithm(id) = %v, want %v", got, alg)
			}

			// Verify IDFromPublicKey and MatchPublicKeyToID.
			derivedID, err := IDFromPublicKey(v.PublicKey)
			if err != nil || derivedID != v.ID {
				t.Fatalf("IDFromPublicKey = (%q, %v), want %q", derivedID, err, v.ID)
			}
			if err := MatchPublicKeyToID(v.PublicKey, v.ID); err != nil {
				t.Fatalf("MatchPublicKeyToID: %v", err)
			}
			if !IsValidPublicKey(v.PublicKey) {
				t.Fatal("expected IsValidPublicKey = true")
			}
			if !IsValidID(v.ID) {
				t.Fatal("expected IsValidID = true")
			}

			// Verify PEM round-trips match vector strings verbatim where supported.
			if v.PublicKeyPEM != "" {
				pubPEM, err := PublicKeyPEM(kp)
				if err != nil || string(pubPEM) != v.PublicKeyPEM {
					t.Fatalf("PublicKeyPEM mismatch (err %v)", err)
				}
				privPEM, err := PrivateKeyPEM(kp)
				if err != nil || string(privPEM) != v.PrivateKeyPEM {
					t.Fatalf("PrivateKeyPEM mismatch (err %v)", err)
				}
				fromPubPEM, err := FromPublicKeyPEM(pre, pubPEM)
				if err != nil {
					t.Fatalf("FromPublicKeyPEM: %v", err)
				}
				if gotPub, err := fromPubPEM.PublicKey(); err != nil || gotPub != v.PublicKey {
					t.Fatalf("FromPublicKeyPEM PublicKey mismatch: %v", err)
				}
				fromPrivPEM, err := FromPrivateKeyPEM(pre, privPEM)
				if err != nil {
					t.Fatalf("FromPrivateKeyPEM: %v", err)
				}
				if gotSeed, err := fromPrivPEM.Seed(); err != nil || !bytes.Equal(gotSeed, seed) {
					t.Fatalf("FromPrivateKeyPEM Seed mismatch: %v", err)
				}
			}

			// Curve keys: verify self Seal/Open round-trip.
			if pre == PrefixByteCurve {
				pt := []byte("vector curve round-trip")
				ct, err := kpSeed.Seal(pt, v.PublicKey)
				if err != nil {
					t.Fatalf("Seal: %v", err)
				}
				got, err := kpSeed.Open(ct, v.PublicKey)
				if err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("Open: got (%q, %v)", got, err)
				}
			}

			// Signing vectors must carry a signature and reproduce deterministic KAT bytes.
			if pre != PrefixByteCurve {
				if v.SignatureHex == "" || v.MessageHex == "" {
					t.Fatal("signing vector missing message_hex or signature_hex")
				}
				msg, err := hex.DecodeString(v.MessageHex)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := hex.DecodeString(v.SignatureHex)
				if err != nil {
					t.Fatal(err)
				}
				pubOnly, err := FromPublicKey(v.PublicKey)
				if err != nil {
					t.Fatalf("FromPublicKey: %v", err)
				}
				if err := pubOnly.Verify(msg, sig); err != nil {
					t.Fatalf("Verify vector signature failed: %v", err)
				}
				// Also verify deterministic signature reproduction.
				if alg == AlgEd25519 {
					gotSig := ed25519.Sign(ed25519.NewKeyFromSeed(rawSeed), msg)
					if !bytes.Equal(gotSig, sig) {
						t.Fatal("Ed25519 deterministic signature mismatch")
					}
				} else {
					params, _ := alg.mldsaParams()
					sk, err := mldsa.NewPrivateKey(params, rawSeed)
					if err != nil {
						t.Fatal(err)
					}
					gotSig, err := sk.SignDeterministic(msg, nil)
					if err != nil || !bytes.Equal(gotSig, sig) {
						t.Fatalf("ML-DSA deterministic signature mismatch: %v", err)
					}
				}
			}
		})
	}

	for _, inv := range vf.Invalid {
		t.Run("invalid/"+inv.Name, func(t *testing.T) {
			switch inv.Kind {
			case "public_key":
				if IsValidPublicKey(inv.Input) {
					t.Fatalf("expected IsValidPublicKey = false for %s", inv.Name)
				}
				_, err := FromPublicKey(inv.Input)
				if err == nil {
					t.Fatalf("expected FromPublicKey error for %s", inv.Name)
				}
				if inv.ExpectError != "" && !errors.Is(err, nkeysError(inv.ExpectError)) {
					t.Fatalf("expected %q, got %v", inv.ExpectError, err)
				}
			case "id":
				if IsValidID(inv.Input) {
					t.Fatalf("expected IsValidID = false for %s", inv.Name)
				}
			case "seed":
				if _, _, _, err := DecodeSeed([]byte(inv.Input)); err == nil {
					t.Fatalf("expected DecodeSeed error for %s", inv.Name)
				}
				if _, err := FromSeed([]byte(inv.Input)); err == nil {
					t.Fatalf("expected FromSeed error for %s", inv.Name)
				}
			default:
				t.Fatalf("unknown invalid case kind %q", inv.Kind)
			}
		})
	}
}
