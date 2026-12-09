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
		{"default", "", nkeys.AlgEd25519},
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
		{"curve-default", []string{"-gen", "curve", "-idout", "-pubout"}, nkeys.AlgX25519, "X"},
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
	if !strings.Contains(string(out), "-pem is not supported for xwing-ml-dsa-44") {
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
	wantKP, err := nkeys.FromRawSeed(nkeys.PrefixByteCurve, rawSeed)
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
