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
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

func TestSigningKeyInteropPEMAndCrypto(t *testing.T) {
	msg := []byte("standard crypto interop test payload")
	algs := []Alg{AlgEd25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}

	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, err := CreatePair(PrefixByteAccount, alg)
			if err != nil {
				t.Fatalf("CreatePair: %v", err)
			}
			wantPub, err := kp.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			wantID, err := kp.ID()
			if err != nil {
				t.Fatal(err)
			}
			wantSeed, err := kp.Seed()
			if err != nil {
				t.Fatal(err)
			}

			// CryptoPublicKey & CryptoSigner cross-verify with nkeys Sign/Verify.
			stdPub, err := CryptoPublicKey(kp)
			if err != nil {
				t.Fatalf("CryptoPublicKey: %v", err)
			}
			signer, err := CryptoSigner(kp)
			if err != nil {
				t.Fatalf("CryptoSigner: %v", err)
			}

			sigFromNKeys, err := kp.Sign(msg)
			if err != nil {
				t.Fatalf("kp.Sign: %v", err)
			}
			sigFromStd, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
			if err != nil {
				t.Fatalf("signer.Sign: %v", err)
			}
			if err := kp.Verify(msg, sigFromStd); err != nil {
				t.Fatalf("kp.Verify(sigFromStd): %v", err)
			}

			switch alg {
			case AlgEd25519:
				edPub, ok := stdPub.(ed25519.PublicKey)
				if !ok {
					t.Fatalf("CryptoPublicKey type = %T, want ed25519.PublicKey", stdPub)
				}
				if !ed25519.Verify(edPub, msg, sigFromNKeys) {
					t.Fatal("ed25519.Verify failed on nkeys signature")
				}
			default:
				mlPub, ok := stdPub.(*mldsa.PublicKey)
				if !ok {
					t.Fatalf("CryptoPublicKey type = %T, want *mldsa.PublicKey", stdPub)
				}
				if err := mldsa.Verify(mlPub, msg, sigFromNKeys, nil); err != nil {
					t.Fatalf("mldsa.Verify failed on nkeys signature: %v", err)
				}
				// Verify CryptoSigner retained an independent copy of the 32-byte seed after local clear().
				_, _, wantRawSeed, err := DecodeSeed(wantSeed)
				if err != nil {
					t.Fatal(err)
				}
				if mlSK, ok := signer.(*mldsa.PrivateKey); !ok || !bytes.Equal(mlSK.Bytes(), wantRawSeed) {
					t.Fatal("CryptoSigner *mldsa.PrivateKey seed does not match original raw seed")
				}
			}

			// PublicKeyPEM -> FromPublicKeyPEM round-trip.
			pubPEM, err := PublicKeyPEM(kp)
			if err != nil {
				t.Fatalf("PublicKeyPEM: %v", err)
			}
			if !bytes.HasPrefix(pubPEM, []byte("-----BEGIN PUBLIC KEY-----")) {
				t.Fatalf("unexpected public PEM header: %q", pubPEM)
			}
			fromPubPEM, err := FromPublicKeyPEM(PrefixByteAccount, pubPEM)
			if err != nil {
				t.Fatalf("FromPublicKeyPEM: %v", err)
			}
			if gotPub, err := fromPubPEM.PublicKey(); err != nil || gotPub != wantPub {
				t.Fatalf("FromPublicKeyPEM PublicKey mismatch: err=%v", err)
			}
			if gotID, err := fromPubPEM.ID(); err != nil || gotID != wantID {
				t.Fatalf("FromPublicKeyPEM ID = %q, want %q (err=%v)", gotID, wantID, err)
			}
			if fromPubPEM.Algorithm() != alg {
				t.Fatalf("FromPublicKeyPEM Algorithm = %v, want %v", fromPubPEM.Algorithm(), alg)
			}
			if err := fromPubPEM.Verify(msg, sigFromNKeys); err != nil {
				t.Fatalf("fromPubPEM.Verify: %v", err)
			}

			// Verify PublicKeyPEM also works on a public-only KeyPair.
			pubPEM2, err := PublicKeyPEM(fromPubPEM)
			if err != nil || !bytes.Equal(pubPEM, pubPEM2) {
				t.Fatalf("PublicKeyPEM on public-only kp mismatch: err=%v", err)
			}

			// PrivateKeyPEM -> FromPrivateKeyPEM round-trip.
			privPEM, err := PrivateKeyPEM(kp)
			if err != nil {
				t.Fatalf("PrivateKeyPEM: %v", err)
			}
			if !bytes.HasPrefix(privPEM, []byte("-----BEGIN PRIVATE KEY-----")) {
				t.Fatalf("unexpected private PEM header: %q", privPEM)
			}
			fromPrivPEM, err := FromPrivateKeyPEM(PrefixByteAccount, privPEM)
			if err != nil {
				t.Fatalf("FromPrivateKeyPEM: %v", err)
			}
			if gotSeed, err := fromPrivPEM.Seed(); err != nil || !bytes.Equal(gotSeed, wantSeed) {
				t.Fatalf("FromPrivateKeyPEM Seed mismatch: err=%v", err)
			}
			if gotPub, err := fromPrivPEM.PublicKey(); err != nil || gotPub != wantPub {
				t.Fatalf("FromPrivateKeyPEM PublicKey mismatch: err=%v", err)
			}
			if gotID, err := fromPrivPEM.ID(); err != nil || gotID != wantID {
				t.Fatalf("FromPrivateKeyPEM ID mismatch: err=%v", err)
			}
			sig2, err := fromPrivPEM.Sign(msg)
			if err != nil {
				t.Fatalf("fromPrivPEM.Sign: %v", err)
			}
			if err := fromPubPEM.Verify(msg, sig2); err != nil {
				t.Fatalf("fromPubPEM.Verify(sig2): %v", err)
			}
		})
	}
}

func TestCurveKeyInteropPEMAndCrypto(t *testing.T) {
	kp, err := CreatePair(PrefixByteCurve, AlgX25519)
	if err != nil {
		t.Fatal(err)
	}
	wantPub, _ := kp.PublicKey()
	wantSeed, _ := kp.Seed()

	stdPub, err := CryptoPublicKey(kp)
	if err != nil {
		t.Fatalf("CryptoPublicKey(curve): %v", err)
	}
	ecdhPub, ok := stdPub.(*ecdh.PublicKey)
	if !ok || ecdhPub.Curve() != ecdh.X25519() {
		t.Fatalf("CryptoPublicKey(curve) = %T, want X25519 *ecdh.PublicKey", stdPub)
	}
	if _, err := CryptoSigner(kp); !errors.Is(err, ErrInvalidCurveKeyOperation) {
		t.Fatalf("CryptoSigner(curve) = %v, want %v", err, ErrInvalidCurveKeyOperation)
	}

	pubPEM, err := PublicKeyPEM(kp)
	if err != nil {
		t.Fatalf("PublicKeyPEM(curve): %v", err)
	}
	fromPub, err := FromPublicKeyPEM(PrefixByteCurve, pubPEM)
	if err != nil {
		t.Fatalf("FromPublicKeyPEM(curve): %v", err)
	}
	if gotPub, err := fromPub.PublicKey(); err != nil || gotPub != wantPub {
		t.Fatalf("curve PublicKeyPEM round-trip mismatch: err=%v", err)
	}

	privPEM, err := PrivateKeyPEM(kp)
	if err != nil {
		t.Fatalf("PrivateKeyPEM(curve): %v", err)
	}
	fromPriv, err := FromPrivateKeyPEM(PrefixByteCurve, privPEM)
	if err != nil {
		t.Fatalf("FromPrivateKeyPEM(curve): %v", err)
	}
	if gotSeed, err := fromPriv.Seed(); err != nil || !bytes.Equal(gotSeed, wantSeed) {
		t.Fatalf("curve PrivateKeyPEM round-trip mismatch: err=%v", err)
	}

	// Verify Seal/Open still works after PEM import.
	peer, _ := CreatePair(PrefixByteCurve, AlgX25519)
	peerPub, _ := peer.PublicKey()
	ct, err := fromPriv.Seal([]byte("secret"), peerPub)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	pt, err := peer.Open(ct, wantPub)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("Open = (%q, %v), want (%q, nil)", pt, err, "secret")
	}

	// Composite PQ curve keys (AlgXWingMLDSA44) have no stdlib PKIX/PKCS#8 PEM mapping yet.
	pqCurve, err := CreatePair(PrefixByteCurve, AlgXWingMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CryptoPublicKey(pqCurve); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("CryptoPublicKey(XPQW) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := PublicKeyPEM(pqCurve); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("PublicKeyPEM(XPQW) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := PrivateKeyPEM(pqCurve); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("PrivateKeyPEM(XPQW) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := CryptoSigner(pqCurve); !errors.Is(err, ErrInvalidCurveKeyOperation) {
		t.Fatalf("CryptoSigner(XPQW) = %v, want %v", err, ErrInvalidCurveKeyOperation)
	}
}

func TestInteropErrors(t *testing.T) {
	if _, err := CryptoPublicKey(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("CryptoPublicKey(nil) = %v, want %v", err, ErrInvalidKey)
	}
	if _, err := CryptoSigner(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("CryptoSigner(nil) = %v, want %v", err, ErrInvalidKey)
	}
	if _, err := PublicKeyPEM(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("PublicKeyPEM(nil) = %v, want %v", err, ErrInvalidKey)
	}
	if _, err := PrivateKeyPEM(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("PrivateKeyPEM(nil) = %v, want %v", err, ErrInvalidKey)
	}

	// Public-only key cannot export PrivateKeyPEM or CryptoSigner.
	kp, _ := CreateUser(AlgEd25519)
	pubStr, _ := kp.PublicKey()
	pubOnly, _ := FromPublicKey(pubStr)
	if _, err := PrivateKeyPEM(pubOnly); !errors.Is(err, ErrPublicKeyOnly) {
		t.Fatalf("PrivateKeyPEM(pubOnly) = %v, want %v", err, ErrPublicKeyOnly)
	}
	if _, err := CryptoSigner(pubOnly); !errors.Is(err, ErrPublicKeyOnly) {
		t.Fatalf("CryptoSigner(pubOnly) = %v, want %v", err, ErrPublicKeyOnly)
	}

	// Invalid prefixes.
	pubPEM, _ := PublicKeyPEM(kp)
	privPEM, _ := PrivateKeyPEM(kp)
	if _, err := FromPublicKeyPEM(PrefixBytePrivate, pubPEM); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("FromPublicKeyPEM(Private) = %v, want %v", err, ErrInvalidPrefixByte)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteSeed, privPEM); !errors.Is(err, ErrInvalidPrefixByte) {
		t.Fatalf("FromPrivateKeyPEM(Seed) = %v, want %v", err, ErrInvalidPrefixByte)
	}

	// Incompatible prefix vs key type (signing key as Curve, Curve key as User).
	if _, err := FromPublicKeyPEM(PrefixByteCurve, pubPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPublicKeyPEM(Curve, mldsa) = %v, want %v", err, ErrIncompatibleKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteCurve, privPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPrivateKeyPEM(Curve, mldsa) = %v, want %v", err, ErrIncompatibleKey)
	}
	ckp, _ := CreatePair(PrefixByteCurve, AlgX25519)
	curvePubPEM, _ := PublicKeyPEM(ckp)
	curvePrivPEM, _ := PrivateKeyPEM(ckp)
	if _, err := FromPublicKeyPEM(PrefixByteUser, curvePubPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPublicKeyPEM(User, x25519) = %v, want %v", err, ErrIncompatibleKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteUser, curvePrivPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPrivateKeyPEM(User, x25519) = %v, want %v", err, ErrIncompatibleKey)
	}

	// Swapped PEM types / garbage.
	if _, err := FromPublicKeyPEM(PrefixByteUser, privPEM); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKeyPEM(privPEM) = %v, want %v", err, ErrInvalidPublicKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteUser, pubPEM); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("FromPrivateKeyPEM(pubPEM) = %v, want %v", err, ErrInvalidPrivateKey)
	}
	if _, err := FromPublicKeyPEM(PrefixByteUser, []byte("not pem")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKeyPEM(bad) = %v, want %v", err, ErrInvalidPublicKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteUser, []byte("not pem")); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("FromPrivateKeyPEM(bad) = %v, want %v", err, ErrInvalidPrivateKey)
	}

	// Unsupported algorithm in valid PEM (ECDSA P-256).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	ecPrivDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	ecPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPrivDER})
	if _, err := FromPublicKeyPEM(PrefixByteUser, ecPubPEM); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("FromPublicKeyPEM(ecdsa) = %v, want %v", err, ErrInvalidAlgorithm)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteUser, ecPrivPEM); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("FromPrivateKeyPEM(ecdsa) = %v, want %v", err, ErrInvalidAlgorithm)
	}

	// Corrupted DER inside valid PEM headers.
	badPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})
	badPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	if _, err := FromPublicKeyPEM(PrefixByteUser, badPubPEM); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKeyPEM(bad DER) = %v, want %v", err, ErrInvalidPublicKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteUser, badPrivPEM); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("FromPrivateKeyPEM(bad DER) = %v, want %v", err, ErrInvalidPrivateKey)
	}

	// Ed25519 signing key rejected for PrefixByteCurve.
	edKP, _ := CreatePair(PrefixByteUser, AlgEd25519)
	edPubPEM, _ := PublicKeyPEM(edKP)
	edPrivPEM, _ := PrivateKeyPEM(edKP)
	if _, err := FromPublicKeyPEM(PrefixByteCurve, edPubPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPublicKeyPEM(Curve, ed25519) = %v, want %v", err, ErrIncompatibleKey)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteCurve, edPrivPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPrivateKeyPEM(Curve, ed25519) = %v, want %v", err, ErrIncompatibleKey)
	}

	// Wiped KeyPair fails CryptoPublicKey, CryptoSigner, PublicKeyPEM, PrivateKeyPEM.
	wiped, _ := CreateUser(AlgEd25519)
	wiped.Wipe()
	if _, err := CryptoPublicKey(wiped); err == nil {
		t.Fatal("expected CryptoPublicKey(wiped) to fail")
	}
	if _, err := CryptoSigner(wiped); err == nil {
		t.Fatal("expected CryptoSigner(wiped) to fail")
	}
	if _, err := PublicKeyPEM(wiped); err == nil {
		t.Fatal("expected PublicKeyPEM(wiped) to fail")
	}
	if _, err := PrivateKeyPEM(wiped); err == nil {
		t.Fatal("expected PrivateKeyPEM(wiped) to fail")
	}
	if _, err := algFromMLDSAParams(mldsa.Parameters{}); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("algFromMLDSAParams(zero) = %v, want %v", err, ErrInvalidAlgorithm)
	}

	// Small-order Ed25519 public key inside a valid PKIX PEM must be rejected.
	smallOrderDER, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	smallOrderPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: smallOrderDER})
	if _, err := FromPublicKeyPEM(PrefixByteUser, smallOrderPEM); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKeyPEM(small-order Ed25519) = %v, want %v", err, ErrInvalidPublicKey)
	}
}

func TestFromPEMKeepsX509Cause(t *testing.T) {
	// An ML-DSA-44 PKCS#8 key in the RFC 9881 "both" form (seed and expanded key),
	// which OpenSSL's genpkey writes by default and crypto/x509 refuses.
	inner, err := asn1.Marshal(struct{ Seed, Expanded []byte }{make([]byte, 32), make([]byte, 2560)})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}}, inner})
	if err != nil {
		t.Fatal(err)
	}
	_, x509Err := x509.ParsePKCS8PrivateKey(der)
	if x509Err == nil {
		t.Fatal("crypto/x509 accepted the both form")
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	_, err = FromPrivateKeyPEM(PrefixByteUser, privPEM)
	if !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("FromPrivateKeyPEM(both form) = %v, want %v", err, ErrInvalidPrivateKey)
	}
	if !strings.Contains(err.Error(), x509Err.Error()) {
		t.Fatalf("FromPrivateKeyPEM(both form) = %q, want it to include %q", err, x509Err)
	}

	badDER := []byte{1, 2, 3}
	_, x509PubErr := x509.ParsePKIXPublicKey(badDER)
	if x509PubErr == nil {
		t.Fatal("crypto/x509 accepted bad DER")
	}
	_, err = FromPublicKeyPEM(PrefixByteUser, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: badDER}))
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("FromPublicKeyPEM(bad DER) = %v, want %v", err, ErrInvalidPublicKey)
	}
	if !strings.Contains(err.Error(), x509PubErr.Error()) {
		t.Fatalf("FromPublicKeyPEM(bad DER) = %q, want it to include %q", err, x509PubErr)
	}

	// ML-DSA PEMs rejected for PrefixByteCurve
	mldsaKP, err := CreateUser(AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	mldsaPubPEM, err := PublicKeyPEM(mldsaKP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromPublicKeyPEM(PrefixByteCurve, mldsaPubPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPublicKeyPEM(Curve, ML-DSA) = %v, want %v", err, ErrIncompatibleKey)
	}
	mldsaPrivPEM, err := PrivateKeyPEM(mldsaKP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromPrivateKeyPEM(PrefixByteCurve, mldsaPrivPEM); !errors.Is(err, ErrIncompatibleKey) {
		t.Fatalf("FromPrivateKeyPEM(Curve, ML-DSA) = %v, want %v", err, ErrIncompatibleKey)
	}
}
