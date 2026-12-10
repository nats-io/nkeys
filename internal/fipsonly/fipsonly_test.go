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

//go:debug fips140=only

// Package fipsonly runs nkeys Ed25519, ML-DSA, and post-quantum XKey (xkv2)
// operations in FIPS 140-3 only mode.
//
// The //go:debug directive above sets GODEBUG=fips140=only for this package's
// test binary alone. The tests live in their own package because the directive
// applies to the whole test binary, and legacy classical X25519 (xkv1) curve
// operations fail in strict FIPS 140-3 mode.
//
// Build with GOFIPS140 (for example GOFIPS140=certified) to run these tests
// against a frozen Go Cryptographic Module instead of the toolchain's own.
// Note: Go Cryptographic Module v1.0.0 does not implement ML-DSA; v1.26.0+ does.
package fipsonly

import (
	"bytes"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

var signingPrefixes = []nkeys.PrefixByte{
	nkeys.PrefixByteOperator,
	nkeys.PrefixByteAccount,
	nkeys.PrefixByteUser,
	nkeys.PrefixByteServer,
	nkeys.PrefixByteCluster,
}

func mldsaAvailableInModule(t *testing.T) bool {
	t.Helper()
	_, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		if strings.HasPrefix(fips140.Version(), "v1.0.") {
			return false
		}
		t.Fatalf("unexpected ML-DSA unavailability in FIPS module %s: %v", fips140.Version(), err)
	}
	return true
}

func TestFIPSModeEnabled(t *testing.T) {
	if !fips140.Enabled() {
		t.Fatal("FIPS 140-3 mode is not enabled: the //go:debug fips140=only directive did not apply")
	}
	if !fips140.Enforced() {
		t.Fatal("FIPS 140-3 strict enforcement is not enabled")
	}
	if strings.HasPrefix(fips140.Version(), "v1.0.") {
		// Pin expected unavailability in frozen FIPS 140-3 module v1.0.x.
		if kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44); err == nil || kp != nil {
			t.Fatalf("expected (nil, err) for ML-DSA-44 in module %s, got (%v, %v)", fips140.Version(), kp, err)
		}
	}
}

// TestKnownAnswer derives key pairs from the first Ed25519 test vector in
// RFC 8032, section 7.1, and checks the public key and signature.
func TestKnownAnswer(t *testing.T) {
	seed := mustDecodeHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	public := mustDecodeHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	signature := mustDecodeHex(t, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

	for _, prefix := range signingPrefixes {
		t.Run(prefix.String(), func(t *testing.T) {
			kp, err := nkeys.FromRawSeed(prefix, seed)
			if err != nil {
				t.Fatal(err)
			}
			want, err := nkeys.Encode(prefix, public)
			if err != nil {
				t.Fatal(err)
			}
			got, err := kp.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("PublicKey() = %q, want %q", got, want)
			}
			sig, err := kp.Sign(nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sig, signature) {
				t.Fatalf("Sign(nil) = %x, want %x", sig, signature)
			}
		})
	}
}

// TestKeyPairLifecycle creates key pairs across all FIPS-approved signing algorithms
// available in the active Go Cryptographic Module, then exercises every operation
// on a key pair restored from the encoded seed.
func TestKeyPairLifecycle(t *testing.T) {
	msg := []byte("nkeys in fips140=only mode")
	algs := []nkeys.Alg{nkeys.AlgEd25519}
	if mldsaAvailableInModule(t) {
		algs = append(algs, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87)
	}
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			for _, prefix := range signingPrefixes {
				t.Run(prefix.String(), func(t *testing.T) {
					created, err := nkeys.CreatePairWithAlg(prefix, alg)
					if err != nil {
						t.Fatal(err)
					}
					if got := created.Algorithm(); got != alg {
						t.Fatalf("Algorithm() = %v, want %v", got, alg)
					}
					seed, err := created.Seed()
					if err != nil {
						t.Fatal(err)
					}
					kp, err := nkeys.FromSeed(seed)
					if err != nil {
						t.Fatal(err)
					}

					pub, err := kp.PublicKey()
					if err != nil {
						t.Fatal(err)
					}
					if got := nkeys.Prefix(pub); got != prefix {
						t.Fatalf("public key prefix = %v, want %v", got, prefix)
					}
					if got := nkeys.Algorithm(pub); got != alg {
						t.Fatalf("public key algorithm = %v, want %v", got, alg)
					}
					if want, err := created.PublicKey(); err != nil || pub != want {
						t.Fatalf("restored public key = %q, want %q (err %v)", pub, want, err)
					}

					id, err := kp.ID()
					if err != nil {
						t.Fatal(err)
					}
					if err := nkeys.MatchPublicKeyToID(pub, id); err != nil {
						t.Fatalf("MatchPublicKeyToID: %v", err)
					}

					priv, err := kp.PrivateKey()
					if err != nil {
						t.Fatal(err)
					}
					if got := nkeys.Prefix(string(priv)); got != nkeys.PrefixBytePrivate {
						t.Fatalf("private key prefix = %v, want %v", got, nkeys.PrefixBytePrivate)
					}

					sig, err := kp.Sign(msg)
					if err != nil {
						t.Fatal(err)
					}
					if err := kp.Verify(msg, sig); err != nil {
						t.Fatalf("Verify with key pair: %v", err)
					}
					pkp, err := nkeys.FromPublicKey(pub)
					if err != nil {
						t.Fatal(err)
					}
					if err := pkp.Verify(msg, sig); err != nil {
						t.Fatalf("Verify with public key: %v", err)
					}
					sig[0] ^= 0xff
					if err := pkp.Verify(msg, sig); !errors.Is(err, nkeys.ErrInvalidSignature) {
						t.Fatalf("Verify of a tampered signature = %v, want %v", err, nkeys.ErrInvalidSignature)
					}
					if alg.IsPostQuantum() {
						ctxSig, err := kp.SignWithContext(msg, nkeys.ContextClientAuthNonceV1)
						if err != nil {
							t.Fatalf("SignWithContext: %v", err)
						}
						if err := pkp.VerifyWithContext(msg, ctxSig, nkeys.ContextClientAuthNonceV1); err != nil {
							t.Fatalf("VerifyWithContext: %v", err)
						}
						if err := pkp.Verify(msg, ctxSig); !errors.Is(err, nkeys.ErrInvalidSignature) {
							t.Fatalf("Verify(ctxSig) = %v, want %v", err, nkeys.ErrInvalidSignature)
						}
					}
				})
			}
		})
	}
}

// TestCreatePairWithApprovedRandom checks the readers that CreatePairWithAlgAndRand
// accepts in FIPS-only mode: nil and crypto/rand.Reader itself.
func TestCreatePairWithApprovedRandom(t *testing.T) {
	readers := []struct {
		name string
		rr   io.Reader
	}{
		{"nil", nil},
		{"rand.Reader", rand.Reader},
	}
	algs := []nkeys.Alg{nkeys.AlgEd25519}
	if mldsaAvailableInModule(t) {
		algs = append(algs, nkeys.AlgMLDSA44)
	}
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			for _, prefix := range signingPrefixes {
				t.Run(prefix.String(), func(t *testing.T) {
					for _, r := range readers {
						t.Run(r.name, func(t *testing.T) {
							kp, err := nkeys.CreatePairWithAlgAndRand(prefix, alg, r.rr)
							if err != nil {
								t.Fatal(err)
							}
							pub, err := kp.PublicKey()
							if err != nil {
								t.Fatal(err)
							}
							if got := nkeys.Prefix(pub); got != prefix {
								t.Fatalf("public key prefix = %v, want %v", got, prefix)
							}
						})
					}
				})
			}
		})
	}
}

func TestPEMInteropFIPS(t *testing.T) {
	msg := []byte("fips pem interop")
	algs := []nkeys.Alg{nkeys.AlgEd25519}
	if mldsaAvailableInModule(t) {
		algs = append(algs, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87)
	}
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			if err != nil {
				t.Fatal(err)
			}
			pubPEM, err := nkeys.PublicKeyPEM(kp)
			if err != nil {
				t.Fatalf("PublicKeyPEM: %v", err)
			}
			privPEM, err := nkeys.PrivateKeyPEM(kp)
			if err != nil {
				t.Fatalf("PrivateKeyPEM: %v", err)
			}
			pubKP, err := nkeys.FromPublicKeyPEM(nkeys.PrefixByteAccount, pubPEM)
			if err != nil {
				t.Fatalf("FromPublicKeyPEM: %v", err)
			}
			privKP, err := nkeys.FromPrivateKeyPEM(nkeys.PrefixByteAccount, privPEM)
			if err != nil {
				t.Fatalf("FromPrivateKeyPEM: %v", err)
			}
			sig, err := privKP.Sign(msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := pubKP.Verify(msg, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestXKeysFIPSMode(t *testing.T) {
	// Standalone X25519 (including default CreateCurveKeys) must fail cleanly with a genuinely nil KeyPair in fips140=only mode.
	if kp, err := nkeys.CreateCurveKeys(); err == nil || kp != nil {
		t.Fatalf("expected (nil, err) for default CreateCurveKeys (X25519) in fips140=only, got (%v, %v)", kp, err)
	}
	if kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgX25519); err == nil || kp != nil {
		t.Fatalf("expected (nil, err) for AlgX25519 keygen in fips140=only, got (%v, %v)", kp, err)
	}
	if kp, err := nkeys.FromRawSeed(nkeys.PrefixByteCurve, make([]byte, 32)); err == nil || kp != nil {
		t.Fatalf("expected (nil, err) for AlgX25519 FromRawSeed in fips140=only, got (%v, %v)", kp, err)
	}

	// PQ XKeys (AlgXWingMLDSA44) require ML-DSA in the active FIPS module.
	if !mldsaAvailableInModule(t) {
		if kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44); err == nil || kp != nil {
			t.Fatalf("expected (nil, err) for AlgXWingMLDSA44 when ML-DSA unavailable, got (%v, %v)", kp, err)
		}
		return
	}

	sender, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	if err != nil {
		t.Fatalf("CreatePairWithAlg(XWing) in fips140=only: %v", err)
	}
	recip, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	if err != nil {
		t.Fatalf("CreatePairWithAlg(XWing) recipient in fips140=only: %v", err)
	}
	senderPub, err := sender.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	recipPub, err := recip.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("fips140=only xkv2 auth callout payload")
	ct, err := sender.Seal(msg, recipPub)
	if err != nil {
		t.Fatalf("Seal xkv2 in fips140=only: %v", err)
	}
	pt, err := recip.Open(ct, senderPub)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("Open xkv2 in fips140=only: got (%q, %v)", pt, err)
	}
	if _, err := sender.SealWithRand(msg, recipPub, bytes.NewReader(make([]byte, 32))); !errors.Is(err, nkeys.ErrCustomEntropyFIPS) {
		t.Fatalf("SealWithRand(custom) in fips140=only: err = %v, want %v", err, nkeys.ErrCustomEntropyFIPS)
	}
	if kp, err := nkeys.CreatePairWithAlgAndRand(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, bytes.NewReader(make([]byte, 32))); !errors.Is(err, nkeys.ErrCustomEntropyFIPS) || kp != nil {
		t.Fatalf("CreatePairWithAlgAndRand(XWing, custom) in fips140=only: got (%v, %v), want (nil, %v)", kp, err, nkeys.ErrCustomEntropyFIPS)
	}

	// Replacing global crypto/rand.Reader must not hijack strict-FIPS key generation.
	origReader := rand.Reader
	rand.Reader = zeroReader{}
	defer func() { rand.Reader = origReader }()

	zeroCurve, err := nkeys.FromRawSeedWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	zeroCurvePub, _ := zeroCurve.PublicKey()

	k1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	if err != nil {
		t.Fatalf("CreatePairWithAlg(XWing) with replaced rand.Reader: %v", err)
	}
	k2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	if err != nil {
		t.Fatalf("CreatePairWithAlg(XWing) #2 with replaced rand.Reader: %v", err)
	}
	p1, _ := k1.PublicKey()
	p2, _ := k2.PublicKey()
	if p1 == zeroCurvePub || p2 == zeroCurvePub || p1 == p2 {
		t.Fatal("CreatePairWithAlg(XWing) in fips140=only trusted replaced global crypto/rand.Reader")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
