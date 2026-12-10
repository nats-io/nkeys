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

package nkeys_test

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readGoDirective(t *testing.T, goModPath string) string {
	t.Helper()
	data, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "go ") {
			return line
		}
	}
	t.Fatalf("no go directive found in %s", goModPath)
	return ""
}

// extractGofmtRules parses the single-quoted gofmt -r rules from AGENTS.md so the
// documented migration script stays continuously tested against v1.0.0.
func extractGofmtRules(t *testing.T, agentsPath string) []string {
	t.Helper()
	data, err := os.ReadFile(agentsPath)
	if err != nil {
		t.Fatalf("read %s: %v", agentsPath, err)
	}
	re := regexp.MustCompile(`'(nkeys\.[^']+ -> nkeys\.[^']+)'`)
	matches := re.FindAllStringSubmatch(string(data), -1)
	if len(matches) == 0 {
		t.Fatalf("no gofmt -r rules found in %s", agentsPath)
	}
	rules := make([]string, 0, len(matches))
	for _, m := range matches {
		rules = append(rules, m[1])
	}
	return rules
}

func TestAgentsGofmtMigrationRules(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping gofmt migration subprocess test in short mode")
	}
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rules := extractGofmtRules(t, filepath.Join(repoRoot, "AGENTS.md"))
	if len(rules) != 24 {
		t.Fatalf("expected 24 gofmt -r rules in AGENTS.md, got %d", len(rules))
	}

	const fixtureV04AndV05 = `package migratefixture

import (
	"crypto/rand"
	"testing"

	"github.com/nats-io/nkeys"
)

func TestMigratedCalls(t *testing.T) {
	raw := make([]byte, 32)

	// v0.4.x / v0.5.0 constructors
	for _, fn := range []func() (nkeys.KeyPair, error){
		func() (nkeys.KeyPair, error) { return nkeys.CreateUser() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateAccount() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateServer() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateCluster() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateOperator() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateCurveKeys() },
		func() (nkeys.KeyPair, error) { return nkeys.CreateCurveKeysWithRand(rand.Reader) },
		func() (nkeys.KeyPair, error) { return nkeys.CreatePair(nkeys.PrefixByteUser) },
		func() (nkeys.KeyPair, error) { return nkeys.CreatePair(nkeys.PrefixByteCurve) },
		func() (nkeys.KeyPair, error) { return nkeys.CreatePairWithRand(nkeys.PrefixByteUser, rand.Reader) },
		func() (nkeys.KeyPair, error) { return nkeys.CreatePairWithRand(nkeys.PrefixByteCurve, rand.Reader) },
		func() (nkeys.KeyPair, error) { return nkeys.FromRawSeed(nkeys.PrefixByteUser, raw) },
		func() (nkeys.KeyPair, error) { return nkeys.FromRawSeed(nkeys.PrefixByteCurve, raw) },
	} {
		kp, err := fn()
		if err != nil {
			t.Fatalf("constructor failed: %v", err)
		}
		if kp == nil || kp.Algorithm() == nkeys.AlgUnknown {
			t.Fatalf("unexpected keypair %v", kp)
		}
	}

	// v0.4.x / v0.5.0 raw encoders
	if _, err := nkeys.Encode(nkeys.PrefixByteUser, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := nkeys.Encode(nkeys.PrefixByteCurve, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := nkeys.EncodeSeed(nkeys.PrefixByteUser, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := nkeys.EncodeSeed(nkeys.PrefixByteCurve, raw); err != nil {
		t.Fatal(err)
	}

	// v0.5.0 *WithAlg APIs
	pqKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	if err != nil || pqKP.Algorithm() != nkeys.AlgMLDSA44 {
		t.Fatalf("CreatePairWithAlg: kp=%v err=%v", pqKP, err)
	}
	pqRandKP, err := nkeys.CreatePairWithAlgAndRand(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65, rand.Reader)
	if err != nil || pqRandKP.Algorithm() != nkeys.AlgMLDSA65 {
		t.Fatalf("CreatePairWithAlgAndRand: kp=%v err=%v", pqRandKP, err)
	}
	rawKP, err := nkeys.FromRawSeedWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44, raw)
	if err != nil || rawKP.Algorithm() != nkeys.AlgMLDSA44 {
		t.Fatalf("FromRawSeedWithAlg: kp=%v err=%v", rawKP, err)
	}
	enc, err := nkeys.EncodeWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44, raw)
	if err != nil {
		t.Fatal(err)
	}
	if alg, _, err := nkeys.DecodeWithAlg(nkeys.PrefixByteUser, enc); err != nil || alg != nkeys.AlgMLDSA44 {
		t.Fatalf("DecodeWithAlg: alg=%v err=%v", alg, err)
	}
	encSeed, err := nkeys.EncodeSeedWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44, raw)
	if err != nil {
		t.Fatal(err)
	}
	if pre, alg, _, err := nkeys.DecodeSeedWithAlg(encSeed); err != nil || pre != nkeys.PrefixByteUser || alg != nkeys.AlgMLDSA44 {
		t.Fatalf("DecodeSeedWithAlg: pre=%v alg=%v err=%v", pre, alg, err)
	}
}
`

	goDirective := readGoDirective(t, filepath.Join(repoRoot, "go.mod"))

	// Test both Option A (classical defaults) and Option B (PQ opt-in).
	variants := []struct {
		name      string
		skipFIPS  bool
		transform func(string) string
	}{
		{
			name:      "classical_preserve",
			skipFIPS:  true, // exercises AlgX25519 which is disallowed under GODEBUG=fips140=only
			transform: func(r string) string { return r },
		},
		{
			name: "pq_opt_in",
			transform: func(r string) string {
				r = strings.ReplaceAll(r, "nkeys.AlgEd25519", "nkeys.AlgMLDSA44")
				r = strings.ReplaceAll(r, "nkeys.AlgX25519", "nkeys.AlgXWingMLDSA44")
				return r
			},
		},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			if v.skipFIPS && fips140.Enforced() {
				t.Skip("skipping classical X25519 migration variant under strict FIPS 140-3 mode")
			}
			dir := t.TempDir()
			goMod := "module migratefixture\n\n" + goDirective + "\n\nrequire github.com/nats-io/nkeys v1.0.0\n\nreplace github.com/nats-io/nkeys => " + repoRoot + "\n"
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0600); err != nil {
				t.Fatal(err)
			}
			// Copy go.sum so offline/sandboxed builds resolve transitive deps cleanly.
			if sumData, err := os.ReadFile(filepath.Join(repoRoot, "go.sum")); err == nil {
				if err := os.WriteFile(filepath.Join(dir, "go.sum"), sumData, 0600); err != nil {
					t.Fatal(err)
				}
			}
			testFile := filepath.Join(dir, "migrate_test.go")
			if err := os.WriteFile(testFile, []byte(fixtureV04AndV05), 0600); err != nil {
				t.Fatal(err)
			}

			for _, rule := range rules {
				cmd := exec.Command("gofmt", "-w", "-r", v.transform(rule), testFile)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("gofmt -r %q failed: %v\n%s", rule, err, out)
				}
			}

			rewritten, err := os.ReadFile(testFile)
			if err != nil {
				t.Fatal(err)
			}
			if regexp.MustCompile(`\bnkeys\.\w*WithAlg\b`).Match(rewritten) {
				t.Fatalf("rewritten file still calls nkeys.*WithAlg:\n%s", rewritten)
			}

			cmd := exec.Command("go", "test", "-mod=mod", "-count=1", "./...")
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("migrated module failed go test:\n%s\nerr: %v\nrewritten:\n%s", out, err, rewritten)
			}
		})
	}
}
