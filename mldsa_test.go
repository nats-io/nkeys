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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestMLDSALifecycleAllVariantsAndRoles(t *testing.T) {
	variants := []struct {
		alg        Alg
		paramChar  byte
		pubKeyLen  int
		idLen      int
		sigSize    int
		digestSize int
		hashFn     func([]byte) []byte
	}{
		{
			alg:        AlgMLDSA44,
			paramChar:  '2',
			pubKeyLen:  base32.StdEncoding.WithPadding(base32.NoPadding).EncodedLen(3 + mldsa.MLDSA44PublicKeySize + 2),
			idLen:      60,
			sigSize:    mldsa.MLDSA44SignatureSize,
			digestSize: sha256.Size,
			hashFn:     func(b []byte) []byte { s := sha256.Sum256(b); return s[:] },
		},
		{
			alg:        AlgMLDSA65,
			paramChar:  '3',
			pubKeyLen:  base32.StdEncoding.WithPadding(base32.NoPadding).EncodedLen(3 + mldsa.MLDSA65PublicKeySize + 2),
			idLen:      85,
			sigSize:    mldsa.MLDSA65SignatureSize,
			digestSize: sha512.Size384,
			hashFn:     func(b []byte) []byte { s := sha512.Sum384(b); return s[:] },
		},
		{
			alg:        AlgMLDSA87,
			paramChar:  '5',
			pubKeyLen:  base32.StdEncoding.WithPadding(base32.NoPadding).EncodedLen(3 + mldsa.MLDSA87PublicKeySize + 2),
			idLen:      111,
			sigSize:    mldsa.MLDSA87SignatureSize,
			digestSize: sha512.Size,
			hashFn:     func(b []byte) []byte { s := sha512.Sum512(b); return s[:] },
		},
	}

	roles := []struct {
		prefix     PrefixByte
		leadChar   byte
		validPub   func(string) bool
		validID    func(string) bool
		otherValid func(string) bool
	}{
		{PrefixByteOperator, 'O', IsValidPublicOperatorKey, IsValidOperatorID, IsValidAccountID},
		{PrefixByteAccount, 'A', IsValidPublicAccountKey, IsValidAccountID, IsValidUserID},
		{PrefixByteUser, 'U', IsValidPublicUserKey, IsValidUserID, IsValidAccountID},
		{PrefixByteServer, 'N', IsValidPublicServerKey, IsValidServerID, IsValidClusterID},
		{PrefixByteCluster, 'C', IsValidPublicClusterKey, IsValidClusterID, IsValidServerID},
	}

	msg := []byte("post-quantum nkeys test message")

	for _, v := range variants {
		t.Run(v.alg.String(), func(t *testing.T) {
			for _, role := range roles {
				t.Run(role.prefix.String(), func(t *testing.T) {
					kp, err := CreatePair(role.prefix, v.alg)
					if err != nil {
						t.Fatalf("CreatePair: %v", err)
					}
					if kp.Algorithm() != v.alg {
						t.Fatalf("Algorithm() = %v, want %v", kp.Algorithm(), v.alg)
					}

					wantSeedPrefix := fmt.Sprintf("S%cPQ%c", role.leadChar, v.paramChar)
					wantKeyPrefix := fmt.Sprintf("%cPQ%c", role.leadChar, v.paramChar)
					wantPrivPrefix := fmt.Sprintf("PPQ%c", v.paramChar)

					seed, err := kp.Seed()
					if err != nil {
						t.Fatalf("Seed: %v", err)
					}
					if len(seed) != maxEncodedSeedLen {
						t.Fatalf("seed len = %d, want %d", len(seed), maxEncodedSeedLen)
					}
					if !strings.HasPrefix(string(seed), wantSeedPrefix) {
						t.Fatalf("seed prefix = %q, want %q", seed[:5], wantSeedPrefix)
					}
					if got := Prefix(string(seed)); got != PrefixByteSeed {
						t.Fatalf("Prefix(seed) = %v, want %v", got, PrefixByteSeed)
					}
					if got := Algorithm(string(seed)); got != v.alg {
						t.Fatalf("Algorithm(seed) = %v, want %v", got, v.alg)
					}

					pub, err := kp.PublicKey()
					if err != nil {
						t.Fatalf("PublicKey: %v", err)
					}
					if len(pub) != v.pubKeyLen {
						t.Fatalf("len(pub) = %d, want %d", len(pub), v.pubKeyLen)
					}
					if !strings.HasPrefix(pub, wantKeyPrefix) {
						t.Fatalf("pub prefix = %q, want %q", pub[:4], wantKeyPrefix)
					}
					if got := Prefix(pub); got != role.prefix {
						t.Fatalf("Prefix(pub) = %v, want %v", got, role.prefix)
					}
					if got := Algorithm(pub); got != v.alg {
						t.Fatalf("Algorithm(pub) = %v, want %v", got, v.alg)
					}
					if !IsValidPublicKey(pub) || !role.validPub(pub) {
						t.Fatalf("expected pub to be valid public key for %s", role.prefix)
					}
					if IsValidID(pub) || role.validID(pub) {
						t.Fatalf("full PQ public key must not pass IsValidID")
					}

					id, err := kp.ID()
					if err != nil {
						t.Fatalf("ID: %v", err)
					}
					if len(id) != v.idLen {
						t.Fatalf("len(id) = %d, want %d", len(id), v.idLen)
					}
					if !strings.HasPrefix(id, wantKeyPrefix) {
						t.Fatalf("id prefix = %q, want %q", id[:4], wantKeyPrefix)
					}
					if got := Prefix(id); got != role.prefix {
						t.Fatalf("Prefix(id) = %v, want %v", got, role.prefix)
					}
					if got := Algorithm(id); got != v.alg {
						t.Fatalf("Algorithm(id) = %v, want %v", got, v.alg)
					}
					if !IsValidID(id) || !role.validID(id) {
						t.Fatalf("expected id to be valid ID for %s", role.prefix)
					}
					if role.otherValid(id) {
						t.Fatalf("expected id to fail wrong role ID validator")
					}
					if IsValidPublicKey(id) || role.validPub(id) {
						t.Fatalf("PQ hash ID must not pass IsValidPublicKey")
					}

					// IDFromPublicKey must match kp.ID().
					derivedID, err := IDFromPublicKey(pub)
					if err != nil {
						t.Fatalf("IDFromPublicKey: %v", err)
					}
					if derivedID != id {
						t.Fatalf("IDFromPublicKey = %q, want %q", derivedID, id)
					}
					if _, err := IDFromPublicKey(id); !errors.Is(err, ErrKeyIDNotPublicKey) {
						t.Fatalf("IDFromPublicKey(id) err = %v, want %v", err, ErrKeyIDNotPublicKey)
					}

					// MatchPublicKeyToID must succeed.
					if err := MatchPublicKeyToID(pub, id); err != nil {
						t.Fatalf("MatchPublicKeyToID: %v", err)
					}

					// FromPublicKey must reject IDs.
					if _, err := FromPublicKey(id); !errors.Is(err, ErrKeyIDNotPublicKey) {
						t.Fatalf("FromPublicKey(id) err = %v, want %v", err, ErrKeyIDNotPublicKey)
					}

					// PrivateKey encodes PPQ<Param> + 32-byte seed.
					priv, err := kp.PrivateKey()
					if err != nil {
						t.Fatalf("PrivateKey: %v", err)
					}
					if len(priv) != 60 || !strings.HasPrefix(string(priv), wantPrivPrefix) {
						t.Fatalf("priv = %q (len %d), want prefix %q len 60", priv, len(priv), wantPrivPrefix)
					}
					if got := Prefix(string(priv)); got != PrefixBytePrivate {
						t.Fatalf("Prefix(priv) = %v, want %v", got, PrefixBytePrivate)
					}
					if got := Algorithm(string(priv)); got != v.alg {
						t.Fatalf("Algorithm(priv) = %v, want %v", got, v.alg)
					}
					privAlg, privRaw, err := Decode(PrefixBytePrivate, priv)
					if err != nil {
						t.Fatalf("Decode(priv): %v", err)
					}
					if privAlg != v.alg || len(privRaw) != seedLen {
						t.Fatalf("Decode(priv) = (%v, len %d), want (%v, %d)", privAlg, len(privRaw), v.alg, seedLen)
					}

					// CompatibleKeyPair works for PQ keys.
					if err := CompatibleKeyPair(kp, role.prefix); err != nil {
						t.Fatalf("CompatibleKeyPair: %v", err)
					}

					// Sign and verify via kp, FromSeed, and FromPublicKey.
					sig, err := kp.Sign(msg)
					if err != nil {
						t.Fatalf("Sign: %v", err)
					}
					if len(sig) != v.sigSize {
						t.Fatalf("len(sig) = %d, want %d", len(sig), v.sigSize)
					}
					if err := kp.Verify(msg, sig); err != nil {
						t.Fatalf("kp.Verify: %v", err)
					}

					restored, err := FromSeed(seed)
					if err != nil {
						t.Fatalf("FromSeed: %v", err)
					}
					if restored.Algorithm() != v.alg {
						t.Fatalf("restored.Algorithm() = %v, want %v", restored.Algorithm(), v.alg)
					}
					if rpub, err := restored.PublicKey(); err != nil || rpub != pub {
						t.Fatalf("restored.PublicKey() mismatch: %v", err)
					}
					if rid, err := restored.ID(); err != nil || rid != id {
						t.Fatalf("restored.ID() mismatch: %v", err)
					}
					if err := restored.Verify(msg, sig); err != nil {
						t.Fatalf("restored.Verify: %v", err)
					}

					pubOnly, err := FromPublicKey(pub)
					if err != nil {
						t.Fatalf("FromPublicKey: %v", err)
					}
					if pubOnly.Algorithm() != v.alg {
						t.Fatalf("pubOnly.Algorithm() = %v, want %v", pubOnly.Algorithm(), v.alg)
					}
					if pid, err := pubOnly.ID(); err != nil || pid != id {
						t.Fatalf("pubOnly.ID() = %q, want %q (err %v)", pid, id, err)
					}
					if err := pubOnly.Verify(msg, sig); err != nil {
						t.Fatalf("pubOnly.Verify: %v", err)
					}

					// Tampered signature and wrong-length signatures must fail.
					badSig := append([]byte{}, sig...)
					badSig[0] ^= 0xff
					if err := pubOnly.Verify(msg, badSig); !errors.Is(err, ErrInvalidSignature) {
						t.Fatalf("Verify(tampered) = %v, want %v", err, ErrInvalidSignature)
					}
					for _, wrongSig := range [][]byte{nil, make([]byte, 64), sig[:len(sig)-1], append(append([]byte{}, sig...), 0)} {
						if err := pubOnly.Verify(msg, wrongSig); !errors.Is(err, ErrInvalidSignature) {
							t.Fatalf("Verify(len %d) = %v, want %v", len(wrongSig), err, ErrInvalidSignature)
						}
					}

					// Independently verify hash input H(fullPubHeader || rawPubKey) without calling hashPublicKeyID.
					rawPubEnvelope, err := decode([]byte(pub))
					if err != nil {
						t.Fatalf("decode(pub): %v", err)
					}
					wantDigest := v.hashFn(rawPubEnvelope)
					rawIDEnvelope, err := decode([]byte(id))
					if err != nil {
						t.Fatalf("decode(id): %v", err)
					}
					if len(rawIDEnvelope) != 3+v.digestSize {
						t.Fatalf("raw ID len = %d, want %d", len(rawIDEnvelope), 3+v.digestSize)
					}
					if !bytes.Equal(rawIDEnvelope[3:], wantDigest) {
						t.Fatalf("independent hash digest mismatch for %s/%s", v.alg, role.prefix)
					}
				})
			}
		})
	}
}

func TestHashIDRoleDomainSeparation(t *testing.T) {
	// Reuse the exact same raw ML-DSA-44 public key bytes under two different roles
	// and verify the hash digests themselves differ (not just the prefix byte).
	kp, err := CreatePair(PrefixByteAccount, AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	acctPub, _ := kp.PublicKey()
	_, rawPub, err := Decode(PrefixByteAccount, []byte(acctPub))
	if err != nil {
		t.Fatal(err)
	}
	userPub, err := Encode(PrefixByteUser, AlgMLDSA44, rawPub)
	if err != nil {
		t.Fatal(err)
	}
	acctID, err := IDFromPublicKey(acctPub)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := IDFromPublicKey(string(userPub))
	if err != nil {
		t.Fatal(err)
	}
	_, acctDigest, err := Decode(PrefixByteAccount, []byte(acctID))
	if err != nil {
		t.Fatal(err)
	}
	_, userDigest, err := Decode(PrefixByteUser, []byte(userID))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(acctDigest, userDigest) {
		t.Fatal("same raw public key under different roles must produce distinct hash digests")
	}
}

func TestCanonicalBase32Rejection(t *testing.T) {
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			kp, err := CreatePair(PrefixByteAccount, alg)
			if err != nil {
				t.Fatal(err)
			}
			pub, _ := kp.PublicKey()
			id, _ := kp.ID()
			seed, _ := kp.Seed()

			// Embedded CR/LF, trailing newline, lowercase, and dropped trailing fragment must fail.
			badIDs := []string{
				id + "\n",
				id + "\r\n",
				id[:10] + "\n" + id[10:],
				strings.ToLower(id),
				id + "A",
				id + "AAA",
			}
			// Mutate unused trailing Base32 pad bits if any exist.
			if rawID, err := decode([]byte(id)); err == nil {
				rawLen := len(rawID) + 2 // include CRC
				unusedBits := len(id)*5 - rawLen*8
				if unusedBits > 0 {
					const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
					lastIdx := strings.IndexByte(alphabet, id[len(id)-1])
					mutated := id[:len(id)-1] + string(alphabet[lastIdx^1])
					badIDs = append(badIDs, mutated)
				}
			}

			for _, bad := range badIDs {
				if IsValidID(bad) {
					t.Fatalf("non-canonical ID %q passed IsValidID", bad)
				}
				if err := MatchPublicKeyToID(pub, bad); err == nil {
					t.Fatalf("non-canonical ID %q passed MatchPublicKeyToID", bad)
				}
			}

			// Mutate unused trailing pad bits on seed (58-char classical has 2 unused bits, 61-char PQ has 1).
			if rawSeed, err := decode(seed); err == nil {
				rawLen := len(rawSeed) + 2
				unusedBits := len(seed)*5 - rawLen*8
				if unusedBits > 0 {
					const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
					lastIdx := strings.IndexByte(alphabet, seed[len(seed)-1])
					mutatedSeed := append(append([]byte(nil), seed[:len(seed)-1]...), alphabet[lastIdx^1])
					if _, _, _, err := DecodeSeed(mutatedSeed); err == nil {
						t.Fatalf("non-canonical seed %q passed DecodeSeed", mutatedSeed)
					}
					if _, err := FromSeed(mutatedSeed); err == nil {
						t.Fatalf("non-canonical seed %q passed FromSeed", mutatedSeed)
					}
				}
			}
		})
	}
}

func TestEd25519IDsAndMatching(t *testing.T) {
	kp, err := CreatePair(PrefixByteAccount, AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	if kp.Algorithm() != AlgEd25519 {
		t.Fatalf("Algorithm() = %v, want %v", kp.Algorithm(), AlgEd25519)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.ID()
	if err != nil {
		t.Fatal(err)
	}
	if pub != id {
		t.Fatalf("Ed25519 pub %q != id %q", pub, id)
	}
	if !IsValidPublicAccountKey(pub) || !IsValidAccountID(id) || !IsValidID(id) {
		t.Fatal("Ed25519 public key must be valid as both public key and ID")
	}
	if got, err := IDFromPublicKey(pub); err != nil || got != pub {
		t.Fatalf("IDFromPublicKey = (%q, %v), want (%q, nil)", got, err, pub)
	}
	if err := MatchPublicKeyToID(pub, id); err != nil {
		t.Fatalf("MatchPublicKeyToID: %v", err)
	}
	if got := Algorithm(pub); got != AlgEd25519 {
		t.Fatalf("Algorithm(pub) = %v, want %v", got, AlgEd25519)
	}
	seed, _ := kp.Seed()
	if seed[0] != 'S' || seed[1] != 'A' || seed[2] != 'A' {
		t.Fatalf("Ed25519 account seed prefix = %q, want SAA", seed[:3])
	}
}

func TestMatchPublicKeyToIDErrors(t *testing.T) {
	kp1, _ := CreatePair(PrefixByteAccount, AlgMLDSA44)
	kp2, _ := CreatePair(PrefixByteAccount, AlgMLDSA44)
	pub1, _ := kp1.PublicKey()
	id1, _ := kp1.ID()
	id2, _ := kp2.ID()

	// Different key -> mismatch
	if err := MatchPublicKeyToID(pub1, id2); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("different key: got %v, want %v", err, ErrKeyIDMismatch)
	}
	// Passing ID as public key -> ErrKeyIDNotPublicKey
	if err := MatchPublicKeyToID(id1, id1); !errors.Is(err, ErrKeyIDNotPublicKey) {
		t.Fatalf("ID as pub: got %v, want %v", err, ErrKeyIDNotPublicKey)
	}
	// Passing full PQ public key as ID -> ErrInvalidID
	if err := MatchPublicKeyToID(pub1, pub1); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("PQ pub as ID: got %v, want %v", err, ErrInvalidID)
	}
	// Different algorithm -> ErrKeyIDMismatch
	edKP, _ := CreatePair(PrefixByteAccount, AlgEd25519)
	edID, _ := edKP.ID()
	if err := MatchPublicKeyToID(pub1, edID); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("different alg: got %v, want %v", err, ErrKeyIDMismatch)
	}
	// Different role -> ErrKeyIDMismatch
	userKP, _ := CreatePair(PrefixByteUser, AlgMLDSA44)
	userID, _ := userKP.ID()
	if err := MatchPublicKeyToID(pub1, userID); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("different role: got %v, want %v", err, ErrKeyIDMismatch)
	}
}

func TestInvalidAlgorithmsAndCorruptKeysRejected(t *testing.T) {
	rawSeed := make([]byte, seedLen)
	for _, badAlg := range []Alg{Alg(7), Alg(0xFF), AlgUnknown} {
		if _, err := CreatePair(PrefixByteUser, badAlg); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("CreatePair(%v) = %v, want %v", badAlg, err, ErrInvalidAlgorithm)
		}
		if _, err := FromRawSeed(PrefixByteUser, badAlg, rawSeed); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("FromRawSeed(%v) = %v, want %v", badAlg, err, ErrInvalidAlgorithm)
		}
		if _, err := Encode(PrefixByteUser, badAlg, rawSeed); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("Encode(%v) = %v, want %v", badAlg, err, ErrInvalidAlgorithm)
		}
		if _, err := EncodeSeed(PrefixByteUser, badAlg, rawSeed); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("EncodeSeed(%v) = %v, want %v", badAlg, err, ErrInvalidAlgorithm)
		}
	}

	// Curve algorithms are invalid for signing prefixes, and signing algs are invalid for Curve.
	if _, err := CreatePair(PrefixByteUser, AlgX25519); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePair(User, X25519) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePair(PrefixByteUser, AlgXWingMLDSA44); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePair(User, XWingMLDSA44) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePair(PrefixByteCurve, AlgMLDSA44); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePair(Curve, MLDSA44) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePair(PrefixByteCurve, AlgEd25519); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePair(Curve, Ed25519) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	// Encode must reject PrefixByteSeed (callers must use EncodeSeed).
	if _, err := Encode(PrefixByteSeed, AlgEd25519, rawSeed); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("Encode(Seed) = %v, want %v", err, ErrInvalidPrefixByte)
	}

	// Wrong length ML-DSA public key (neither digest nor full key size).
	badLen, err := Encode(PrefixByteUser, AlgMLDSA44, make([]byte, 100))
	if err != nil {
		t.Fatal(err)
	}
	if IsValidPublicKey(string(badLen)) {
		t.Fatal("wrong-length ML-DSA key passed IsValidPublicKey")
	}
	if IsValidID(string(badLen)) {
		t.Fatal("wrong-length ML-DSA key passed IsValidID")
	}
	if _, err := FromPublicKey(string(badLen)); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKey(wrong len) = %v, want %v", err, ErrInvalidPublicKey)
	}

	// PQ seed with non-zero reserved trailing bits in b3 must be rejected.
	b0 := byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5)
	b1 := ((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low
	b2 := (pqParamMLDSA44 >> 1) & 0x0F
	b3 := ((pqParamMLDSA44 & 0x01) << 7) | 1 // invalid non-zero reserved bit
	badSeed := encodeRaw([]byte{b0, b1, b2, b3}, rawSeed)
	if _, _, _, err := DecodeSeed(badSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(dirty b3) = %v, want %v", err, ErrInvalidSeed)
	}
	if got := Prefix(string(badSeed)); got != PrefixByteUnknown {
		t.Fatalf("Prefix(dirty b3) = %v, want %v", got, PrefixByteUnknown)
	}
	if got := Algorithm(string(badSeed)); got != AlgUnknown {
		t.Fatalf("Algorithm(dirty b3) = %v, want %v", got, AlgUnknown)
	}

	// PQ key with non-zero reserved low 3 bits in b2 must be rejected.
	badHdr := []byte{byte(PrefixByteUser) | pqLeadLow3, pqByte1Val | ((pqParamMLDSA44 >> 4) & 1), ((pqParamMLDSA44 & 0x0F) << 4) | 1}
	badPQ := encodeRaw(badHdr, make([]byte, sha256.Size))
	if IsValidID(string(badPQ)) || IsValidPublicKey(string(badPQ)) {
		t.Fatal("PQ header with dirty reserved bits must be rejected")
	}
}

func TestParseDecoratedMLDSACreds(t *testing.T) {
	user, err := CreatePair(PrefixByteUser, AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := user.Seed()
	if err != nil {
		t.Fatal(err)
	}
	creds := fmt.Sprintf(`-----BEGIN NATS USER JWT-----
eyJ0eXAiOiJKV1QiLCJhbGciOiJNTC1EU0EtNDQifQ.eyJzdWIiOiJ0ZXN0In0.sig
------END NATS USER JWT------

-----BEGIN USER NKEY SEED-----
%s
------END USER NKEY SEED------
`, seed)

	parsed, err := ParseDecoratedUserNKey([]byte(creds))
	if err != nil {
		t.Fatalf("ParseDecoratedUserNKey: %v", err)
	}
	if parsed.Algorithm() != AlgMLDSA44 {
		t.Fatalf("parsed.Algorithm() = %v, want %v", parsed.Algorithm(), AlgMLDSA44)
	}
	wantPub, _ := user.PublicKey()
	gotPub, _ := parsed.PublicKey()
	if gotPub != wantPub {
		t.Fatalf("parsed public key mismatch")
	}

	// Indented bare seed line with CRLF must also parse cleanly.
	indented := []byte("   " + string(seed) + "\r\n")
	parsedBare, err := ParseDecoratedUserNKey(indented)
	if err != nil {
		t.Fatalf("ParseDecoratedUserNKey(indented): %v", err)
	}
	if got, _ := parsedBare.PublicKey(); got != wantPub {
		t.Fatal("indented bare seed public key mismatch")
	}
}

func TestMLDSASeedOwnershipWipeAndDeterministicRand(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, seedLen)
	kp1, err := CreatePairWithRand(PrefixByteUser, AlgMLDSA44, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := FromRawSeed(PrefixByteUser, AlgMLDSA44, raw)
	if err != nil {
		t.Fatal(err)
	}
	pub1, _ := kp1.PublicKey()
	pub2, _ := kp2.PublicKey()
	if pub1 != pub2 {
		t.Fatal("CreatePairWithRand and FromRawSeed with identical 32-byte seed must match")
	}

	// Mutating the slice returned by Seed() must not corrupt kp1.
	seedCopy, err := kp1.Seed()
	if err != nil {
		t.Fatal(err)
	}
	clear(seedCopy)
	if kp1.Algorithm() != AlgMLDSA44 {
		t.Fatal("mutating returned Seed() slice corrupted Algorithm()")
	}
	if sig, err := kp1.Sign([]byte("ok")); err != nil || kp1.Verify([]byte("ok"), sig) != nil {
		t.Fatalf("mutating returned Seed() slice broke Sign/Verify: %v", err)
	}

	// After Wipe(), all operations must fail cleanly.
	kp1.Wipe()
	if kp1.Algorithm() != AlgUnknown {
		t.Fatalf("after Wipe(), Algorithm() = %v, want %v", kp1.Algorithm(), AlgUnknown)
	}
	if _, err := kp1.Seed(); err == nil {
		t.Fatal("expected Seed() to fail after Wipe()")
	}
	if _, err := kp1.PublicKey(); err == nil {
		t.Fatal("expected PublicKey() to fail after Wipe()")
	}
	if _, err := kp1.ID(); err == nil {
		t.Fatal("expected ID() to fail after Wipe()")
	}
	if _, err := kp1.PrivateKey(); err == nil {
		t.Fatal("expected PrivateKey() to fail after Wipe()")
	}
	if _, err := kp1.Sign([]byte("ok")); err == nil {
		t.Fatal("expected Sign() to fail after Wipe()")
	}
	if err := kp1.Verify([]byte("ok"), nil); err == nil {
		t.Fatal("expected Verify() to fail after Wipe()")
	}

	pubKP, err := FromPublicKey(pub2)
	if err != nil {
		t.Fatal(err)
	}
	pubKP.Wipe()
	if pubKP.Algorithm() != AlgUnknown {
		t.Fatalf("after pub.Wipe(), Algorithm() = %v, want %v", pubKP.Algorithm(), AlgUnknown)
	}

	// Verify curve key Wipe() also invalidates it.
	ck, err := CreateCurveKeys(AlgX25519)
	if err != nil {
		t.Fatal(err)
	}
	ck.Wipe()
	if ck.Algorithm() != AlgUnknown {
		t.Fatalf("after curve Wipe(), Algorithm() = %v, want %v", ck.Algorithm(), AlgUnknown)
	}
	if _, err := ck.PublicKey(); err == nil {
		t.Fatal("expected curve PublicKey() to fail after Wipe()")
	}
}

func TestStrkeyAndPublicEdgeCases(t *testing.T) {
	// Exercise IsValidEncoding on valid and invalid inputs.
	kp, err := CreatePair(PrefixByteUser, AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := kp.Seed()
	pubStr, _ := kp.PublicKey()
	idStr, _ := kp.ID()
	if !IsValidEncoding(seed) || !IsValidEncoding([]byte(pubStr)) || !IsValidEncoding([]byte(idStr)) {
		t.Fatal("expected valid encodings to pass IsValidEncoding")
	}
	if IsValidEncoding(nil) || IsValidEncoding([]byte("!!!")) || IsValidEncoding([]byte("AAAA")) {
		t.Fatal("expected invalid encodings to fail IsValidEncoding")
	}

	// Exercise PrefixByte.String() and Alg.String() for all values including unknown.
	for _, tc := range []struct {
		p    PrefixByte
		want string
	}{
		{PrefixByteOperator, "operator"},
		{PrefixByteServer, "server"},
		{PrefixByteCluster, "cluster"},
		{PrefixByteAccount, "account"},
		{PrefixByteUser, "user"},
		{PrefixByteSeed, "seed"},
		{PrefixBytePrivate, "private"},
		{PrefixByteCurve, "curve"},
		{PrefixByteUnknown, "unknown"},
	} {
		if got := tc.p.String(); got != tc.want {
			t.Fatalf("PrefixByte(%d).String() = %q, want %q", tc.p, got, tc.want)
		}
	}
	if got := AlgUnknown.String(); got != "unknown" {
		t.Fatalf("AlgUnknown.String() = %q, want unknown", got)
	}
	for _, tc := range []struct {
		alg  Alg
		want bool
	}{
		{AlgEd25519, false},
		{AlgX25519, false},
		{AlgMLDSA44, true},
		{AlgMLDSA65, true},
		{AlgMLDSA87, true},
		{AlgXWingMLDSA44, true},
		{AlgUnknown, false},
	} {
		if got := tc.alg.IsPostQuantum(); got != tc.want {
			t.Fatalf("%v.IsPostQuantum() = %v, want %v", tc.alg, got, tc.want)
		}
	}

	// Exercise internal Alg helpers on all variants including unknown.
	if AlgEd25519.publicKeySize() != 32 || AlgX25519.publicKeySize() != 32 ||
		AlgXWingMLDSA44.publicKeySize() != xwingMLDSA44PubKeySize || AlgUnknown.publicKeySize() != 0 {
		t.Fatal("unexpected publicKeySize")
	}
	if AlgEd25519.idDigestSize() != 32 || AlgX25519.idDigestSize() != 32 || AlgUnknown.idDigestSize() != 0 {
		t.Fatal("unexpected idDigestSize")
	}
	if _, err := AlgEd25519.pqParam(); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("AlgEd25519.pqParam() = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := algFromPQParam(0); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("algFromPQParam(0) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := AlgUnknown.mldsaParams(); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("AlgUnknown.mldsaParams() = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if err := checkValidAlgForPrefix(PrefixBytePrivate, AlgUnknown); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("checkValidAlgForPrefix(Private, Unknown) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if err := checkValidAlgForPrefix(PrefixByteSeed, AlgEd25519); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("checkValidAlgForPrefix(Seed, Ed25519) = %v, want %v", err, ErrInvalidPrefixByte)
	}

	// Exercise Decode / Prefix / Algorithm / decodeHeader / decodeSeedRaw error paths.
	if _, _, err := Decode(PrefixByteUnknown, seed); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("Decode(Unknown) = %v, want %v", err, ErrInvalidPrefixByte)
	}
	if _, _, err := Decode(PrefixByteSeed, []byte(pubStr)); err == nil {
		t.Fatal("expected Decode(Seed, pub) to fail")
	}
	if _, _, err := Decode(PrefixByteAccount, []byte(pubStr)); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("Decode(Account, userPub) = %v, want %v", err, ErrInvalidPrefixByte)
	}
	if _, _, err := Decode(PrefixByteUser, seed); err == nil {
		t.Fatal("expected Decode(User, seed) to fail")
	}
	if Prefix("not-valid") != PrefixByteUnknown || Prefix("") != PrefixByteUnknown {
		t.Fatal("expected PrefixByteUnknown for invalid inputs")
	}
	if Algorithm("not-valid") != AlgUnknown || Algorithm("") != AlgUnknown {
		t.Fatal("expected AlgUnknown for invalid inputs")
	}
	if _, _, _, _, err := decodeHeader(nil); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("decodeHeader(nil) = %v, want %v", err, ErrInvalidEncoding)
	}
	if _, _, _, _, err := decodeHeader([]byte{byte(PrefixByteUser) | pqLeadLow3}); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("decodeHeader(short PQ) = %v, want %v", err, ErrInvalidEncoding)
	}
	if _, _, _, _, err := decodeHeader([]byte{byte(PrefixByteUser) | pqLeadLow3, 0x00, 0x00}); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("decodeHeader(bad b1) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	// PQ private key with isID=1 must be rejected.
	pqPrivWithID := encodeRaw([]byte{
		byte(PrefixBytePrivate) | pqLeadLow3,
		pqByte1Val | ((pqParamMLDSA44 >> 4) & 1),
		((pqParamMLDSA44 & 0x0F) << 4) | pqIDBit,
	}, make([]byte, 32))
	if _, _, err := Decode(PrefixBytePrivate, pqPrivWithID); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("Decode(PQ private with isID) = %v, want %v", err, ErrInvalidPrivateKey)
	}
	if _, _, _, err := decodeSeedRaw([]byte{0}); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("decodeSeedRaw(short) = %v, want %v", err, ErrInvalidSeed)
	}
	// Short classical seed (wrong payload length) and short 4-byte PQ seed.
	shortSeed := encodeRaw([]byte{byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5), (byte(PrefixByteUser) & 0x18) << 3}, make([]byte, 16))
	if _, _, _, err := DecodeSeed(shortSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(short classical) = %v, want %v", err, ErrInvalidSeed)
	}
	shortPQSeed := encodeRaw([]byte{byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5), ((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low}, make([]byte, 1))
	if _, _, _, err := DecodeSeed(shortPQSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(short PQ) = %v, want %v", err, ErrInvalidSeed)
	}

	// Non-curve public-only KeyPair operations (Seal/SealWithRand/Open/Verify after Wipe).
	pubOnly, err := FromPublicKey(pubStr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pubOnly.Seal([]byte("x"), pubStr); !errors.Is(err, ErrInvalidNKeyOperation) {
		t.Fatalf("pubOnly.Seal = %v, want %v", err, ErrInvalidNKeyOperation)
	}
	if _, err := pubOnly.SealWithRand([]byte("x"), pubStr, nil); !errors.Is(err, ErrInvalidNKeyOperation) {
		t.Fatalf("pubOnly.SealWithRand = %v, want %v", err, ErrInvalidNKeyOperation)
	}
	if _, err := pubOnly.Open([]byte("x"), pubStr); !errors.Is(err, ErrInvalidNKeyOperation) {
		t.Fatalf("pubOnly.Open = %v, want %v", err, ErrInvalidNKeyOperation)
	}
	pubOnly.Wipe()
	if _, err := pubOnly.PublicKey(); err == nil {
		t.Fatal("expected pubOnly.PublicKey() after Wipe to fail")
	}
	if err := pubOnly.Verify([]byte("x"), []byte("y")); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("pubOnly.Verify after Wipe = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if err := CompatibleKeyPair(pubOnly, PrefixByteUser); err == nil {
		t.Fatal("expected CompatibleKeyPair(wiped) to fail")
	}
	if err := kp.Verify([]byte("x"), []byte("bad")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("kp.Verify(bad sig) = %v, want %v", err, ErrInvalidSignature)
	}
	edKP, _ := CreatePair(PrefixByteUser, AlgEd25519)
	if err := edKP.Verify([]byte("x"), []byte("bad")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("edKP.Verify(bad sig) = %v, want %v", err, ErrInvalidSignature)
	}

	// Direct pub.Verify edge cases (curve public key, short Ed25519 key, nil ML-DSA pub).
	ckp, _ := CreateCurveKeys(AlgX25519)
	cpubStr, _ := ckp.PublicKey()
	cpubOnly, _ := FromPublicKey(cpubStr)
	if err := cpubOnly.Verify([]byte("x"), []byte("y")); !errors.Is(err, ErrInvalidCurveKeyOperation) {
		t.Fatalf("cpubOnly.Verify = %v, want %v", err, ErrInvalidCurveKeyOperation)
	}
	if err := (&pub{pre: PrefixByteUser, alg: AlgEd25519, pub: []byte{1, 2, 3}}).Verify([]byte("x"), []byte("y")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("short ed25519 pub.Verify = %v, want %v", err, ErrInvalidPublicKey)
	}
	if err := (&pub{pre: PrefixByteUser, alg: AlgMLDSA44}).Verify([]byte("x"), []byte("y")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("nil mldsa pub.Verify = %v, want %v", err, ErrInvalidPublicKey)
	}

	// newKP error paths (bad alg and bad raw seed length).
	if _, err := newKP(PrefixByteUser, AlgUnknown, make([]byte, 32), nil); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("newKP(AlgUnknown) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := newKP(PrefixByteUser, AlgMLDSA44, []byte{1, 2, 3}, nil); err == nil {
		t.Fatal("expected newKP(MLDSA44, short) to fail")
	}

	// Additional strkey decodeHeader / decodeSeedRaw / decodePublicKey / decodeID / Prefix / Algorithm edge cases.
	badPrefixRaw := encodeRaw([]byte{byte(PrefixByteUnknown)}, make([]byte, 32))
	if Prefix(string(badPrefixRaw)) != PrefixByteUnknown {
		t.Fatal("expected PrefixByteUnknown for bad prefix")
	}
	if Algorithm(string(badPrefixRaw)) != AlgUnknown {
		t.Fatal("expected AlgUnknown for bad prefix")
	}
	unknownPQParam := encodeRaw([]byte{byte(PrefixByteUser) | pqLeadLow3, pqByte1Val, 0x00}, make([]byte, 32))
	if _, _, err := Decode(PrefixByteUser, unknownPQParam); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("Decode(unknown PQ param) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	privEncoded, _ := kp.PrivateKey()
	if IsValidPublicKey(string(privEncoded)) {
		t.Fatal("expected private key to fail IsValidPublicKey")
	}
	if IsValidID(string(privEncoded)) {
		t.Fatal("expected private key to fail IsValidID")
	}
	shortClassicalPub := encodeRaw([]byte{byte(PrefixByteUser)}, make([]byte, 16))
	if IsValidID(string(shortClassicalPub)) {
		t.Fatal("expected short classical key to fail IsValidID")
	}
	shortMLDSAPub := encodeRaw([]byte{
		byte(PrefixByteUser) | pqLeadLow3,
		pqByte1Val | ((pqParamMLDSA44 >> 4) & 1),
		(pqParamMLDSA44 & 0x0F) << 4,
	}, make([]byte, 32))
	if IsValidPublicKey(string(shortMLDSAPub)) {
		t.Fatal("expected short ML-DSA public key to fail IsValidPublicKey")
	}
	// Seed error paths: invalid pub role, unknown PQ param, curve+MLDSA mismatch, short PQ payload, unassigned b1 band.
	badRoleSeed := encodeRaw([]byte{byte(PrefixByteSeed) | (byte(PrefixByteUnknown) >> 5), (byte(PrefixByteUnknown) & 0x18) << 3}, make([]byte, 32))
	if _, _, _, err := DecodeSeed(badRoleSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(bad role) = %v, want %v", err, ErrInvalidSeed)
	}
	unknownPQParamSeed := encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5),
		((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low,
		0x00, 0x00,
	}, make([]byte, 32))
	if _, _, _, err := DecodeSeed(unknownPQParamSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(unknown PQ param) = %v, want %v", err, ErrInvalidSeed)
	}
	badB2PQSeed := encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5),
		((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low,
		0x10, 0x00,
	}, make([]byte, 32))
	if _, _, _, err := DecodeSeed(badB2PQSeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(bad b2) = %v, want %v", err, ErrInvalidSeed)
	}
	curveMLDSASeed := encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteCurve) >> 5),
		((byte(PrefixByteCurve) & 0x18) << 3) | pqSeedB1Low,
		(pqParamMLDSA44 >> 1) & 0x0F,
		(pqParamMLDSA44 & 0x01) << 7,
	}, make([]byte, 32))
	if _, _, _, err := DecodeSeed(curveMLDSASeed); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(curve+MLDSA) = %v, want %v", err, ErrInvalidSeed)
	}
	shortPQSeedPayload := encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5),
		((byte(PrefixByteUser) & 0x18) << 3) | pqSeedB1Low,
		(pqParamMLDSA44 >> 1) & 0x0F,
		(pqParamMLDSA44 & 0x01) << 7,
	}, make([]byte, 16))
	if _, _, _, err := DecodeSeed(shortPQSeedPayload); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(short PQ payload) = %v, want %v", err, ErrInvalidSeed)
	}
	unassignedSeedBand := encodeRaw([]byte{
		byte(PrefixByteSeed) | (byte(PrefixByteUser) >> 5),
		((byte(PrefixByteUser) & 0x18) << 3) | 0x05,
	}, make([]byte, 32))
	if _, _, _, err := DecodeSeed(unassignedSeedBand); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(unassigned band) = %v, want %v", err, ErrInvalidSeed)
	}

	// Short reader on CreatePairWithRand for ML-DSA and Ed25519.
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44} {
		if got, err := CreatePairWithRand(PrefixByteUser, alg, bytes.NewReader([]byte{1, 2, 3})); err == nil || got != nil {
			t.Fatalf("CreatePairWithRand(%v, short) = (%v, %v), want (nil, err)", alg, got, err)
		}
	}

	// Leading/trailing whitespace (e.g. LF/CRLF from file reads) is trimmed by FromSeed,
	// FromCurveSeed, DecodeSeed, and FromPublicKey, while embedded whitespace and wire validators stay strict.
	for _, pair := range []KeyPair{kp, edKP, ckp} {
		s, _ := pair.Seed()
		p, _ := pair.PublicKey()
		id, _ := pair.ID()

		wrappedSeed := append(append([]byte(" \t\r\n"), s...), '\r', '\n', ' ')
		gotFromSeed, err := FromSeed(wrappedSeed)
		if err != nil {
			t.Fatalf("FromSeed(trimmed %v): %v", pair.Algorithm(), err)
		}
		gotSeed, _ := gotFromSeed.Seed()
		if !bytes.Equal(gotSeed, s) {
			t.Fatalf("FromSeed stored non-canonical seed: %q != %q", gotSeed, s)
		}
		if pair.Algorithm() == AlgXWingMLDSA44 || pair.Algorithm() == AlgX25519 {
			if _, err := FromCurveSeed(wrappedSeed); err != nil {
				t.Fatalf("FromCurveSeed(trimmed %v): %v", pair.Algorithm(), err)
			}
		}
		wantPre, wantAlg, wantRaw, err := DecodeSeed(s)
		if err != nil {
			t.Fatalf("DecodeSeed(%v): %v", pair.Algorithm(), err)
		}
		gotPre, gotAlg, gotRaw, err := DecodeSeed(wrappedSeed)
		if err != nil {
			t.Fatalf("DecodeSeed(trimmed %v): %v", pair.Algorithm(), err)
		}
		if gotPre != wantPre || gotAlg != wantAlg || !bytes.Equal(gotRaw, wantRaw) {
			t.Fatalf("DecodeSeed(trimmed %v) mismatch", pair.Algorithm())
		}

		gotFromPub, err := FromPublicKey(" \n" + p + "\r\n ")
		if err != nil {
			t.Fatalf("FromPublicKey(trimmed %v): %v", pair.Algorithm(), err)
		}
		if gotPub, _ := gotFromPub.PublicKey(); gotPub != p {
			t.Fatalf("FromPublicKey returned non-canonical pub")
		}

		// Embedded newline must still fail in FromSeed / DecodeSeed / FromPublicKey.
		embeddedSeed := append(append([]byte(nil), s[:10]...), '\n')
		embeddedSeed = append(embeddedSeed, s[10:]...)
		if _, err := FromSeed(embeddedSeed); err == nil {
			t.Fatalf("FromSeed(%v) unexpectedly accepted embedded newline", pair.Algorithm())
		}
		if _, _, _, err := DecodeSeed(embeddedSeed); err == nil {
			t.Fatalf("DecodeSeed(%v) unexpectedly accepted embedded newline", pair.Algorithm())
		}
		if _, err := FromPublicKey(p[:10] + "\n" + p[10:]); err == nil {
			t.Fatalf("FromPublicKey(%v) unexpectedly accepted embedded newline", pair.Algorithm())
		}

		// Strict wire/ID validators must still reject trailing newlines.
		if IsValidPublicKey(p + "\n") {
			t.Fatalf("IsValidPublicKey(%v) unexpectedly accepted trailing newline", pair.Algorithm())
		}
		if IsValidID(id + "\n") {
			t.Fatalf("IsValidID(%v) unexpectedly accepted trailing newline", pair.Algorithm())
		}
		if IsValidEncoding(append(append([]byte(nil), s...), '\n')) {
			t.Fatalf("IsValidEncoding(%v) unexpectedly accepted trailing newline", pair.Algorithm())
		}
	}

	// Upper-bound length checks match the largest valid encodings (ML-DSA-87) and reject
	// oversized inputs before allocating.
	kp87, err := CreatePair(PrefixByteOperator, AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	seed87, _ := kp87.Seed()
	pub87, _ := kp87.PublicKey()
	id87, _ := kp87.ID()
	if len(pub87) != maxEncodedKeyLen || len(seed87) != maxEncodedSeedLen || len(id87) != maxEncodedIDLen {
		t.Fatalf("ML-DSA-87 encoded lengths (%d, %d, %d) != max bounds (%d, %d, %d)",
			len(pub87), len(seed87), len(id87), maxEncodedKeyLen, maxEncodedSeedLen, maxEncodedIDLen)
	}
	oversizedKey := bytes.Repeat([]byte{'A'}, maxEncodedKeyLen+1)
	if _, err := decode(oversizedKey); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("decode(oversized) = %v, want %v", err, ErrInvalidEncoding)
	}
	if IsValidEncoding(oversizedKey) {
		t.Fatal("expected oversized input to fail IsValidEncoding")
	}
	if _, _, _, err := DecodeSeed(bytes.Repeat([]byte{'S'}, maxEncodedSeedLen+1)); !errors.Is(err, ErrInvalidSeed) {
		t.Fatalf("DecodeSeed(oversized) = %v, want %v", err, ErrInvalidSeed)
	}
	if IsValidID(strings.Repeat("U", maxEncodedIDLen+1)) {
		t.Fatal("expected oversized input to fail IsValidID")
	}
}

func TestMLDSASignVerifyWithContext(t *testing.T) {
	msg := []byte("domain-separated-nonce-payload")
	contexts := []string{
		ContextClientAuthNonceV1,
		ContextLeafAuthNonceV1,
		ContextProxyAuthNonceV1,
		strings.Repeat("x", MaxContextLength),
	}
	tooLongCtx := strings.Repeat("x", MaxContextLength+1)

	for _, alg := range []Alg{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			kp, err := CreatePair(PrefixByteUser, alg)
			if err != nil {
				t.Fatal(err)
			}
			pkStr, err := kp.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			pub, err := FromPublicKey(pkStr)
			if err != nil {
				t.Fatal(err)
			}

			// Empty context matches Sign/Verify.
			emptySig, err := kp.SignWithContext(msg, "")
			if err != nil {
				t.Fatalf("SignWithContext(empty): %v", err)
			}
			if err := kp.Verify(msg, emptySig); err != nil {
				t.Fatalf("Verify(emptySig): %v", err)
			}
			if err := pub.VerifyWithContext(msg, emptySig, ""); err != nil {
				t.Fatalf("pub.VerifyWithContext(empty): %v", err)
			}

			for i, ctx := range contexts {
				sig, err := kp.SignWithContext(msg, ctx)
				if err != nil {
					t.Fatalf("SignWithContext(%q): %v", ctx, err)
				}
				if err := kp.VerifyWithContext(msg, sig, ctx); err != nil {
					t.Fatalf("kp.VerifyWithContext(%q): %v", ctx, err)
				}
				if err := pub.VerifyWithContext(msg, sig, ctx); err != nil {
					t.Fatalf("pub.VerifyWithContext(%q): %v", ctx, err)
				}
				// Must NOT verify under empty context (kills signing oracle).
				if err := kp.Verify(msg, sig); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("kp.Verify(ctxSig) = %v, want %v", err, ErrInvalidSignature)
				}
				if err := pub.Verify(msg, sig); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("pub.Verify(ctxSig) = %v, want %v", err, ErrInvalidSignature)
				}
				// Empty-context sig must NOT verify under non-empty context.
				if err := pub.VerifyWithContext(msg, emptySig, ctx); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("pub.VerifyWithContext(emptySig, %q) = %v, want %v", ctx, err, ErrInvalidSignature)
				}
				// Must NOT verify under a different context.
				otherCtx := contexts[(i+1)%len(contexts)]
				if err := pub.VerifyWithContext(msg, sig, otherCtx); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("pub.VerifyWithContext(wrong ctx) = %v, want %v", err, ErrInvalidSignature)
				}
			}

			// Context > 255 bytes must fail with ErrInvalidContext.
			if _, err := kp.SignWithContext(msg, tooLongCtx); !errors.Is(err, ErrInvalidContext) {
				t.Fatalf("SignWithContext(>255) = %v, want %v", err, ErrInvalidContext)
			}
			if err := kp.VerifyWithContext(msg, emptySig, tooLongCtx); !errors.Is(err, ErrInvalidContext) {
				t.Fatalf("kp.VerifyWithContext(>255) = %v, want %v", err, ErrInvalidContext)
			}
			if err := pub.VerifyWithContext(msg, emptySig, tooLongCtx); !errors.Is(err, ErrInvalidContext) {
				t.Fatalf("pub.VerifyWithContext(>255) = %v, want %v", err, ErrInvalidContext)
			}
			// Public-only key cannot sign with context.
			if _, err := pub.SignWithContext(msg, ContextClientAuthNonceV1); !errors.Is(err, ErrCannotSign) {
				t.Fatalf("pub.SignWithContext = %v, want %v", err, ErrCannotSign)
			}
			// Wiped key fails both SignWithContext and VerifyWithContext.
			kp.Wipe()
			if _, err := kp.SignWithContext(msg, ContextClientAuthNonceV1); err == nil {
				t.Fatal("expected SignWithContext after Wipe to fail")
			}
			if err := kp.VerifyWithContext(msg, emptySig, ContextClientAuthNonceV1); err == nil {
				t.Fatal("expected VerifyWithContext after Wipe to fail")
			}
		})
	}

	// Ed25519: empty context works, non-empty context fails closed with ErrContextNotSupported.
	edKP, err := CreatePair(PrefixByteUser, AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	edPubStr, err := edKP.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := FromPublicKey(edPubStr)
	if err != nil {
		t.Fatal(err)
	}
	edSig, err := edKP.SignWithContext(msg, "")
	if err != nil {
		t.Fatalf("ed SignWithContext(empty): %v", err)
	}
	if err := edPub.VerifyWithContext(msg, edSig, ""); err != nil {
		t.Fatalf("ed VerifyWithContext(empty): %v", err)
	}
	if _, err := edKP.SignWithContext(msg, ContextClientAuthNonceV1); !errors.Is(err, ErrContextNotSupported) {
		t.Fatalf("ed SignWithContext(non-empty) = %v, want %v", err, ErrContextNotSupported)
	}
	if err := edKP.VerifyWithContext(msg, edSig, ContextClientAuthNonceV1); !errors.Is(err, ErrContextNotSupported) {
		t.Fatalf("ed kp.VerifyWithContext(non-empty) = %v, want %v", err, ErrContextNotSupported)
	}
	if err := edPub.VerifyWithContext(msg, edSig, ContextClientAuthNonceV1); !errors.Is(err, ErrContextNotSupported) {
		t.Fatalf("ed pub.VerifyWithContext(non-empty) = %v, want %v", err, ErrContextNotSupported)
	}

	// Curve keys reject SignWithContext and VerifyWithContext.
	ckp, err := CreateCurveKeys(AlgX25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ckp.SignWithContext(msg, ContextClientAuthNonceV1); !errors.Is(err, ErrInvalidCurveKeyOperation) {
		t.Fatalf("ckp.SignWithContext = %v, want %v", err, ErrInvalidCurveKeyOperation)
	}
	if err := ckp.VerifyWithContext(msg, edSig, ContextClientAuthNonceV1); !errors.Is(err, ErrInvalidCurveKeyOperation) {
		t.Fatalf("ckp.VerifyWithContext = %v, want %v", err, ErrInvalidCurveKeyOperation)
	}
}

func BenchmarkSignAlgorithms(b *testing.B) {
	msg := []byte("benchmark-nonce-payload")
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		b.Run(alg.String(), func(b *testing.B) {
			kp, err := CreatePair(PrefixByteUser, alg)
			if err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := kp.Sign(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestHeaderAndRandEdgeCases(t *testing.T) {
	// CreatePairWithRand with explicit crypto/rand.Reader for Ed25519
	edKP, err := CreatePairWithRand(PrefixByteUser, AlgEd25519, rand.Reader)
	if err != nil {
		t.Fatalf("CreatePairWithRand(Ed25519, rand.Reader): %v", err)
	}
	if edKP.Algorithm() != AlgEd25519 {
		t.Fatalf("Algorithm() = %v, want %v", edKP.Algorithm(), AlgEd25519)
	}

	// Internal header/ID validation edge cases
	if _, err := encodeHeader(PrefixBytePrivate, AlgMLDSA44, true); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("encodeHeader(Private, MLDSA44, isID=true) = %v, want %v", err, ErrInvalidPrivateKey)
	}
	if _, err := hashPublicKeyID(PrefixByteUser, AlgEd25519, make([]byte, 32)); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("hashPublicKeyID(Ed25519) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	idHdr, err := encodeHeader(PrefixByteUser, AlgMLDSA44, true)
	if err != nil {
		t.Fatal(err)
	}
	shortPQID := string(encodeRaw(idHdr, make([]byte, 16)))
	if _, _, _, err := decodeID(shortPQID); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("decodeID(short PQ ID) = %v, want %v", err, ErrInvalidID)
	}
	if IsValidUserID(shortPQID) {
		t.Fatal("IsValidUserID accepted truncated PQ ID digest")
	}
	pubHdr, err := encodeHeader(PrefixByteUser, AlgMLDSA44, false)
	if err != nil {
		t.Fatal(err)
	}
	nonIDDigest := string(encodeRaw(pubHdr, make([]byte, 32)))
	if _, _, _, err := decodeID(nonIDDigest); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("decodeID(isID=false 32B) = %v, want %v", err, ErrInvalidID)
	}
}

func BenchmarkPublicVerifyAlgorithms(b *testing.B) {
	msg := []byte("benchmark-nonce-payload")
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		b.Run(alg.String(), func(b *testing.B) {
			kp, err := CreatePair(PrefixByteUser, alg)
			if err != nil {
				b.Fatal(err)
			}
			sig, err := kp.Sign(msg)
			if err != nil {
				b.Fatal(err)
			}
			pk, err := kp.PublicKey()
			if err != nil {
				b.Fatal(err)
			}
			pub, err := FromPublicKey(pk)
			if err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := pub.Verify(msg, sig); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
