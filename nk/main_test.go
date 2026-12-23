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

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

func buildNK(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "nk")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build nk failed: %v\n%s", err, out)
	}
	return bin
}

func TestNKGenSignVerifyAndOutputs(t *testing.T) {
	bin := buildNK(t)
	dir := t.TempDir()
	msgFile := filepath.Join(dir, "msg.txt")
	if err := os.WriteFile(msgFile, []byte("hello post-quantum nk"), 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		algFlag string
		wantAlg nkeys.Alg
	}{
		{"default", "", nkeys.AlgMLDSA44},
		{"ml-dsa-44", "ml-dsa-44", nkeys.AlgMLDSA44},
		{"ml-dsa-65", "ml-dsa-65", nkeys.AlgMLDSA65},
		{"ml-dsa-87", "ml-dsa-87", nkeys.AlgMLDSA87},
		{"ed25519", "ed25519", nkeys.AlgEd25519},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-gen", "user", "-idout", "-pubout"}
			if tc.algFlag != "" {
				args = append(args, "-alg", tc.algFlag)
			}
			out, err := exec.Command(bin, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("nk %v failed: %v\n%s", args, err, out)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) != 3 {
				t.Fatalf("expected 3 output lines (seed, id, pub), got %d:\n%s", len(lines), out)
			}
			seed, id, pub := lines[0], lines[1], lines[2]
			if got := nkeys.Algorithm(seed); got != tc.wantAlg {
				t.Fatalf("Algorithm(seed) = %v, want %v", got, tc.wantAlg)
			}
			if !nkeys.IsValidUserID(id) {
				t.Fatalf("expected valid user ID, got %q", id)
			}
			if !nkeys.IsValidPublicUserKey(pub) {
				t.Fatalf("expected valid public user key, got %q", pub)
			}
			if err := nkeys.MatchPublicKeyToID(pub, id); err != nil {
				t.Fatalf("MatchPublicKeyToID failed: %v", err)
			}

			seedFile := filepath.Join(dir, tc.name+".seed")
			pubFile := filepath.Join(dir, tc.name+".pub")
			sigFile := filepath.Join(dir, tc.name+".sig")
			if err := os.WriteFile(seedFile, []byte(seed+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pubFile, []byte(pub+"\n"), 0600); err != nil {
				t.Fatal(err)
			}

			// Sign with -inkey
			sigOut, err := exec.Command(bin, "-sign", msgFile, "-inkey", seedFile).CombinedOutput()
			if err != nil {
				t.Fatalf("nk -sign failed: %v\n%s", err, sigOut)
			}
			if err := os.WriteFile(sigFile, sigOut, 0600); err != nil {
				t.Fatal(err)
			}

			// Verify with -pubin
			verOut, err := exec.Command(bin, "-verify", msgFile, "-pubin", pubFile, "-sigfile", sigFile).CombinedOutput()
			if err != nil {
				t.Fatalf("nk -verify failed: %v\n%s", err, verOut)
			}
			if !strings.Contains(string(verOut), "Verified OK") {
				t.Fatalf("expected Verified OK, got %q", verOut)
			}

			// Derive ID from -pubin
			idOut, err := exec.Command(bin, "-pubin", pubFile, "-idout").CombinedOutput()
			if err != nil {
				t.Fatalf("nk -pubin -idout failed: %v\n%s", err, idOut)
			}
			if strings.TrimSpace(string(idOut)) != id {
				t.Fatalf("derived ID = %q, want %q", strings.TrimSpace(string(idOut)), id)
			}

			// Also verify reading from a combined multi-line file (ID + pub + seed) picks the right key.
			combinedFile := filepath.Join(dir, tc.name+".combined")
			if err := os.WriteFile(combinedFile, []byte(id+"\n"+pub+"\n"+seed+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			sigCombined, err := exec.Command(bin, "-sign", msgFile, "-inkey", combinedFile).CombinedOutput()
			if err != nil {
				t.Fatalf("nk -sign from combined file failed: %v\n%s", err, sigCombined)
			}
			sigCombinedFile := filepath.Join(dir, tc.name+".combined.sig")
			if err := os.WriteFile(sigCombinedFile, sigCombined, 0600); err != nil {
				t.Fatal(err)
			}
			verCombined, err := exec.Command(bin, "-verify", msgFile, "-pubin", combinedFile, "-sigfile", sigCombinedFile).CombinedOutput()
			if err != nil || !strings.Contains(string(verCombined), "Verified OK") {
				t.Fatalf("nk -verify from combined file failed: %v\n%s", err, verCombined)
			}

			// Export PEM + ID together from -inkey
			privPEMAndID, err := exec.Command(bin, "-inkey", seedFile, "-pem", "-idout").CombinedOutput()
			if err != nil {
				t.Fatalf("nk -inkey -pem -idout failed: %v\n%s", err, privPEMAndID)
			}
			if !strings.Contains(string(privPEMAndID), "-----BEGIN PRIVATE KEY-----") || !strings.Contains(string(privPEMAndID), id) {
				t.Fatalf("nk -inkey -pem -idout missing PEM or ID:\n%s", privPEMAndID)
			}
			if _, err := nkeys.FromPrivateKeyPEM(nkeys.PrefixByteUser, privPEMAndID); err != nil {
				t.Fatalf("FromPrivateKeyPEM failed: %v", err)
			}
			pubPEM, err := exec.Command(bin, "-pubin", pubFile, "-pem").CombinedOutput()
			if err != nil {
				t.Fatalf("nk -pubin -pem failed: %v\n%s", err, pubPEM)
			}
			if _, err := nkeys.FromPublicKeyPEM(nkeys.PrefixByteUser, pubPEM); err != nil {
				t.Fatalf("FromPublicKeyPEM failed: %v", err)
			}
		})
	}
}

func TestNKVanitySingleCPU(t *testing.T) {
	bin := buildNK(t)
	cmd := exec.Command(bin, "-gen", "user", "-alg", "ml-dsa-44", "-pre", "A")
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nk vanity (GOMAXPROCS=1) failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines (seed, id), got %d:\n%s", len(lines), out)
	}
	if !strings.HasPrefix(lines[1], "UPQ2") || lines[1][5] != 'A' {
		t.Fatalf("unexpected vanity PQ ID: %q", lines[1])
	}
}

func TestNKGenCurveAlgorithms(t *testing.T) {
	bin := buildNK(t)
	cases := []struct {
		name       string
		args       []string
		wantAlg    nkeys.Alg
		wantPrefix string
	}{
		{"curve-default", []string{"-gen", "curve", "-idout", "-pubout"}, nkeys.AlgXWingMLDSA44, "XPQW"},
		{"curve-xwing-flag", []string{"-gen", "curve", "-alg", "xwing-ml-dsa-44", "-idout", "-pubout"}, nkeys.AlgXWingMLDSA44, "XPQW"},
		{"curve-x25519-flag", []string{"-gen", "curve", "-alg", "x25519", "-idout", "-pubout"}, nkeys.AlgX25519, "X"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := exec.Command(bin, tc.args...).CombinedOutput()
			if err != nil {
				t.Fatalf("nk %v failed: %v\n%s", tc.args, err, out)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) != 3 {
				t.Fatalf("expected 3 lines, got %d:\n%s", len(lines), out)
			}
			seed, id, pub := lines[0], lines[1], lines[2]
			if got := nkeys.Algorithm(seed); got != tc.wantAlg {
				t.Fatalf("Algorithm(seed) = %v, want %v", got, tc.wantAlg)
			}
			if !strings.HasPrefix(id, tc.wantPrefix) || !nkeys.IsValidCurveID(id) {
				t.Fatalf("unexpected curve ID: %q", id)
			}
			if !strings.HasPrefix(pub, tc.wantPrefix) || !nkeys.IsValidPublicCurveKey(pub) {
				t.Fatalf("unexpected curve pub: %q", pub)
			}
			if err := nkeys.MatchPublicKeyToID(pub, id); err != nil {
				t.Fatalf("MatchPublicKeyToID: %v", err)
			}
		})
	}
}

func TestNKCurveEdgeCasesAndEntropy(t *testing.T) {
	bin := buildNK(t)
	dir := t.TempDir()

	// -gen curve -alg xwing-ml-dsa-44 -pem must fail fast with a clear message.
	out, err := exec.Command(bin, "-gen", "curve", "-alg", "xwing-ml-dsa-44", "-pem").CombinedOutput()
	if err == nil {
		t.Fatalf("expected -gen curve -alg xwing-ml-dsa-44 -pem to fail, got:\n%s", out)
	}
	if !strings.Contains(string(out), "-pem is not supported for X-Wing+ML-DSA-44") {
		t.Fatalf("unexpected error for -gen curve -alg xwing-ml-dsa-44 -pem: %s", out)
	}

	// -gen x25519 must be rejected (use -gen curve -alg x25519).
	out, err = exec.Command(bin, "-gen", "x25519").CombinedOutput()
	if err == nil {
		t.Fatalf("expected -gen x25519 to fail, got:\n%s", out)
	}

	// -gen curve -alg xwing-ml-dsa-44 -pre A must match XPQW after the 5-char header.
	out, err = exec.Command(bin, "-gen", "curve", "-alg", "xwing-ml-dsa-44", "-pre", "A").CombinedOutput()
	if err != nil {
		t.Fatalf("-gen curve -alg xwing-ml-dsa-44 -pre A failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "XPQW") || lines[1][5] != 'A' {
		t.Fatalf("unexpected curve vanity output:\n%s", out)
	}

	// -gen curve -alg x25519 -e <file> must actually use the supplied entropy file.
	rawSeed := bytes.Repeat([]byte{0x42}, 32)
	entFile := filepath.Join(dir, "ent.bin")
	if err := os.WriteFile(entFile, rawSeed, 0600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(bin, "-gen", "curve", "-alg", "x25519", "-e", entFile, "-pubout").CombinedOutput()
	if err != nil {
		t.Fatalf("-gen curve -alg x25519 -e failed: %v\n%s", err, out)
	}
	lines = strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d:\n%s", len(lines), out)
	}
	wantKP, err := nkeys.FromRawSeed(nkeys.PrefixByteCurve, nkeys.AlgX25519, rawSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantPub, _ := wantKP.PublicKey()
	if lines[1] != wantPub {
		t.Fatalf("-gen curve -alg x25519 -e did not use entropy file: got %q, want %q", lines[1], wantPub)
	}

	// Vanity generation with an exhausted entropy file must surface the read error,
	// not report max attempts exhausted.
	shortEnt := filepath.Join(dir, "short.bin")
	if err := os.WriteFile(shortEnt, []byte{1, 2, 3}, 0600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(bin, "-gen", "user", "-pre", "A", "-e", shortEnt).CombinedOutput()
	if err == nil {
		t.Fatalf("expected vanity with short entropy file to fail, got:\n%s", out)
	}
	if strings.Contains(string(out), "Failed to generate prefix after") {
		t.Fatalf("expected underlying entropy error, got misleading message:\n%s", out)
	}
}

// writeCurveKey creates a curve key pair with alg and writes its seed and public key to dir.
func writeCurveKey(t *testing.T, dir, name string, alg nkeys.Alg) (kp nkeys.KeyPair, seedFile, pubFile string) {
	t.Helper()
	kp, err := nkeys.CreatePair(nkeys.PrefixByteCurve, alg)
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
	seedFile = filepath.Join(dir, name+".seed")
	pubFile = filepath.Join(dir, name+".pub")
	if err := os.WriteFile(seedFile, seed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubFile, []byte(pub), 0600); err != nil {
		t.Fatal(err)
	}
	return kp, seedFile, pubFile
}

func TestNKSealOpen(t *testing.T) {
	bin := buildNK(t)
	// binary content with a trailing newline, which -open must write back unchanged
	plain := append([]byte("hello post-quantum nk\x00\xff"), '\n')

	for _, alg := range []nkeys.Alg{nkeys.AlgXWingMLDSA44, nkeys.AlgX25519} {
		t.Run(alg.String(), func(t *testing.T) {
			dir := t.TempDir()
			sender, senderSeed, senderPub := writeCurveKey(t, dir, "sender", alg)
			recipient, recipientSeed, recipientPub := writeCurveKey(t, dir, "recipient", alg)
			_, _, otherPub := writeCurveKey(t, dir, "other", alg)

			plainFile := filepath.Join(dir, "plain")
			if err := os.WriteFile(plainFile, plain, 0600); err != nil {
				t.Fatal(err)
			}

			// nk -seal, then nk -open: raw bytes in files, nothing on stdout
			ctFile := filepath.Join(dir, "ct")
			if out, err := exec.Command(bin, "-seal", plainFile, "-out", ctFile, "-inkey", senderSeed, "-peerkey", recipientPub).CombinedOutput(); err != nil || len(out) != 0 {
				t.Fatalf("-seal: %v, output %q", err, out)
			}
			gotFile := filepath.Join(dir, "got")
			if out, err := exec.Command(bin, "-open", ctFile, "-out", gotFile, "-inkey", recipientSeed, "-peerkey", senderPub).CombinedOutput(); err != nil || len(out) != 0 {
				t.Fatalf("-open: %v, output %q", err, out)
			}
			if got, _ := os.ReadFile(gotFile); !bytes.Equal(got, plain) {
				t.Fatalf("-open = %q, want %q", got, plain)
			}

			// what nk seals, the library opens: the file is the raw ciphertext
			ct, err := os.ReadFile(ctFile)
			if err != nil {
				t.Fatal(err)
			}
			wantVersion := "xkv2"
			if alg == nkeys.AlgX25519 {
				wantVersion = "xkv1"
			}
			if !bytes.HasPrefix(ct, []byte(wantVersion)) {
				t.Fatalf("ciphertext starts %q, want %q", ct[:4], wantVersion)
			}
			senderPubKey, _ := sender.PublicKey()
			if pt, err := recipient.Open(ct, senderPubKey); err != nil || !bytes.Equal(pt, plain) {
				t.Fatalf("library Open of nk ciphertext = %q, %v", pt, err)
			}

			// what the library seals, nk opens
			recipientPubKey, _ := recipient.PublicKey()
			libCT, err := sender.Seal(plain, recipientPubKey)
			if err != nil {
				t.Fatal(err)
			}
			libFile := filepath.Join(dir, "lib-ct")
			if err := os.WriteFile(libFile, libCT, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "-open", libFile, "-out", gotFile, "-inkey", recipientSeed, "-peerkey", senderPub).CombinedOutput(); err != nil {
				t.Fatalf("-open of library ciphertext: %v %q", err, out)
			}
			if got, _ := os.ReadFile(gotFile); !bytes.Equal(got, plain) {
				t.Fatalf("-open of library ciphertext = %q, want %q", got, plain)
			}

			// a ciphertext that was changed, or that claims another sender, does not open
			tampered := append([]byte{}, ct...)
			tampered[len(tampered)-1] ^= 1
			tamperedFile := filepath.Join(dir, "tampered")
			if err := os.WriteFile(tamperedFile, tampered, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "-open", tamperedFile, "-out", gotFile, "-inkey", recipientSeed, "-peerkey", senderPub).CombinedOutput(); err == nil {
				t.Fatalf("-open of tampered ciphertext succeeded: %q", out)
			}
			if out, err := exec.Command(bin, "-open", ctFile, "-out", gotFile, "-inkey", recipientSeed, "-peerkey", otherPub).CombinedOutput(); err == nil {
				t.Fatalf("-open with the wrong sender succeeded: %q", out)
			}
		})
	}
}

func TestNKSealOpenErrors(t *testing.T) {
	bin := buildNK(t)
	dir := t.TempDir()
	plainFile := filepath.Join(dir, "plain")
	if err := os.WriteFile(plainFile, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	_, xwSeed, xwPub := writeCurveKey(t, dir, "xwing", nkeys.AlgXWingMLDSA44)
	_, _, x25519Pub := writeCurveKey(t, dir, "x25519", nkeys.AlgX25519)
	outFile := filepath.Join(dir, "out")

	user, err := nkeys.CreateUser(nkeys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	userSeed, _ := user.Seed()
	userSeedFile := filepath.Join(dir, "user.seed")
	if err := os.WriteFile(userSeedFile, userSeed, 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"seal without -out", []string{"-seal", plainFile, "-inkey", xwSeed, "-peerkey", xwPub}, "Seal requires -out <file>"},
		{"open without -out", []string{"-open", plainFile, "-inkey", xwSeed, "-peerkey", xwPub}, "Open requires -out <file>"},
		{"seal without -peerkey", []string{"-seal", plainFile, "-out", outFile, "-inkey", xwSeed}, "requires the sender curve seed via -inkey and the recipient public curve key via -peerkey"},
		{"open without -inkey", []string{"-open", plainFile, "-out", outFile, "-peerkey", xwPub}, "requires the recipient curve seed via -inkey and the sender public curve key via -peerkey"},
		{"seal with a signing seed", []string{"-seal", plainFile, "-out", outFile, "-inkey", userSeedFile, "-peerkey", xwPub}, "Seal requires a curve seed"},
		{"seal across envelopes", []string{"-seal", plainFile, "-out", outFile, "-inkey", xwSeed, "-peerkey", x25519Pub}, ""},
		{"open a file that is not a ciphertext", []string{"-open", plainFile, "-out", outFile, "-inkey", xwSeed, "-peerkey", xwPub}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := exec.Command(bin, tc.args...).CombinedOutput()
			if err == nil {
				t.Fatalf("nk %v succeeded:\n%s", tc.args, out)
			}
			if tc.want != "" && !strings.Contains(string(out), tc.want) {
				t.Fatalf("nk %v: got %q, want it to contain %q", tc.args, out, tc.want)
			}
		})
	}
}

// TestNKSealOpenFIPS runs nk in Go's strict FIPS 140-3 mode: X-Wing keys can
// be created, sealed to and opened, while X25519 is refused, whether nk
// creates the key or is given one made outside FIPS mode.
func TestNKSealOpenFIPS(t *testing.T) {
	bin := buildNK(t)
	dir := t.TempDir()
	fips := func(args ...string) ([]byte, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		return cmd.CombinedOutput()
	}
	plain := []byte("fips140=only nk payload\x00\xff")
	plainFile := filepath.Join(dir, "plain")
	if err := os.WriteFile(plainFile, plain, 0600); err != nil {
		t.Fatal(err)
	}

	// x-wing keys made by nk in fips mode
	var seeds, pubs [2]string
	for i, name := range []string{"sender", "recipient"} {
		seed, err := fips("-gen", "curve", "-alg", "xwing-ml-dsa-44")
		if err != nil {
			t.Fatalf("-gen curve -alg xwing-ml-dsa-44: %v\n%s", err, seed)
		}
		seeds[i] = filepath.Join(dir, name+".seed")
		if err := os.WriteFile(seeds[i], seed, 0600); err != nil {
			t.Fatal(err)
		}
		pub, err := fips("-inkey", seeds[i], "-pubout")
		if err != nil {
			t.Fatalf("-pubout: %v\n%s", err, pub)
		}
		pubs[i] = filepath.Join(dir, name+".pub")
		if err := os.WriteFile(pubs[i], pub, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctFile := filepath.Join(dir, "ct")
	if out, err := fips("-seal", plainFile, "-out", ctFile, "-inkey", seeds[0], "-peerkey", pubs[1]); err != nil {
		t.Fatalf("-seal: %v\n%s", err, out)
	}
	if ct, _ := os.ReadFile(ctFile); !bytes.HasPrefix(ct, []byte("xkv2")) {
		t.Fatalf("ciphertext is not xkv2")
	}
	gotFile := filepath.Join(dir, "got")
	if out, err := fips("-open", ctFile, "-out", gotFile, "-inkey", seeds[1], "-peerkey", pubs[0]); err != nil {
		t.Fatalf("-open: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(gotFile); !bytes.Equal(got, plain) {
		t.Fatalf("-open = %q, want %q", got, plain)
	}

	// x25519 is refused: nk creating one, and nk given one made outside fips mode
	if out, err := fips("-gen", "curve", "-alg", "x25519"); err == nil || !strings.Contains(string(out), "X25519 is not allowed in FIPS 140-only mode") {
		t.Fatalf("-gen curve -alg x25519 in fips mode: %v\n%s", err, out)
	}
	_, xSeed, xPub := writeCurveKey(t, dir, "x25519", nkeys.AlgX25519)
	if out, err := fips("-seal", plainFile, "-out", filepath.Join(dir, "x-ct"), "-inkey", xSeed, "-peerkey", xPub); err == nil || !strings.Contains(string(out), "X25519 is not allowed in FIPS 140-only mode") {
		t.Fatalf("-seal with x25519 in fips mode: %v\n%s", err, out)
	}
}

func TestGetVersionUsesLinkerVersion(t *testing.T) {
	orig := Version
	defer func() { Version = orig }()

	Version = "v9.9.9"
	if v := getVersion(); v != "v9.9.9" {
		t.Fatalf("expected linker version v9.9.9, got %q", v)
	}
}

func TestGetVersionFallbackIsNonEmpty(t *testing.T) {
	orig := Version
	defer func() { Version = orig }()

	// Simulates a `go install ...@version` build where ldflags did not set Version.
	Version = ""
	if v := getVersion(); v == "" {
		t.Fatal("expected a non-empty fallback version when Version is unset")
	}
}
