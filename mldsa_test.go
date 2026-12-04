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
					kp, err := CreatePairWithAlg(role.prefix, v.alg)
					if err != nil {
						t.Fatalf("CreatePairWithAlg: %v", err)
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
					if len(seed) != 61 {
						t.Fatalf("seed len = %d, want 61", len(seed))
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
	kp, err := CreatePairWithAlg(PrefixByteAccount, AlgMLDSA44)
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
			kp, err := CreatePairWithAlg(PrefixByteAccount, alg)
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
	kp, err := CreatePairWithAlg(PrefixByteAccount, AlgEd25519)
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
	kp1, _ := CreateAccount()
	kp2, _ := CreateAccount()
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
	edKP, _ := CreatePairWithAlg(PrefixByteAccount, AlgEd25519)
	edID, _ := edKP.ID()
	if err := MatchPublicKeyToID(pub1, edID); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("different alg: got %v, want %v", err, ErrKeyIDMismatch)
	}
	// Different role -> ErrKeyIDMismatch
	userKP, _ := CreateUser()
	userID, _ := userKP.ID()
	if err := MatchPublicKeyToID(pub1, userID); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("different role: got %v, want %v", err, ErrKeyIDMismatch)
	}
}

func TestInvalidAlgorithmsAndCorruptKeysRejected(t *testing.T) {
	rawSeed := make([]byte, seedLen)
	for _, badAlg := range []Alg{Alg(6), Alg(7), AlgUnknown} {
		if _, err := CreatePairWithAlg(PrefixByteUser, badAlg); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("CreatePairWithAlg(%v) = %v, want %v", badAlg, err, ErrInvalidAlgorithm)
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
	if _, err := CreatePairWithAlg(PrefixByteUser, AlgX25519); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePairWithAlg(User, X25519) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePairWithAlg(PrefixByteUser, AlgXWingMLDSA44); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePairWithAlg(User, XWingMLDSA44) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePairWithAlg(PrefixByteCurve, AlgMLDSA44); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePairWithAlg(Curve, MLDSA44) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CreatePairWithAlg(PrefixByteCurve, AlgEd25519); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CreatePairWithAlg(Curve, Ed25519) = %v, want %v", err, ErrInvalidAlgorithm)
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
	user, err := CreateUser()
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
	kp1, err := CreatePairWithRand(PrefixByteUser, bytes.NewReader(raw))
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
	ck, err := CreateCurveKeys()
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

func BenchmarkSignAlgorithms(b *testing.B) {
	msg := []byte("benchmark-nonce-payload")
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		b.Run(alg.String(), func(b *testing.B) {
			kp, err := CreatePairWithAlg(PrefixByteUser, alg)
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

func BenchmarkPublicVerifyAlgorithms(b *testing.B) {
	msg := []byte("benchmark-nonce-payload")
	for _, alg := range []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		b.Run(alg.String(), func(b *testing.B) {
			kp, err := CreatePairWithAlg(PrefixByteUser, alg)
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
