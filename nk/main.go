// Copyright 2018-2026 The NATS Authors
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
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/nats-io/nkeys"
)

// this will be set during compilation when a release is made on tools
var Version string

// getVersion returns the release version. Builds made with `go install
// .../nk@vX.Y.Z` do not set Version via ldflags, so fall back to the module
// version recorded in the build info.
func getVersion() string {
	if Version != "" {
		return Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

const defaultVanMax = 10_000_000

func usage() {
	log.Fatalf(`Usage: nk [options]
    -v, -version          Show version
    -gen <type>           Generate key for [user|account|server|cluster|operator|curve]
    -alg <alg>            Algorithm for -gen: [ml-dsa-44|ml-dsa-65|ml-dsa-87|ed25519|xwing-ml-dsa-44|x25519] (default ml-dsa-44; xwing-ml-dsa-44 for curve)
    -sign <file>          Sign <file> with -inkey <keyfile>
    -verify <file>        Verify <file> with -inkey <keyfile> or -pubin <public> and -sigfile <file>
    -seal <file>          Encrypt <file> to -out <file> from -inkey <sender curve seed> to -peerkey <recipient curve public key>
    -open <file>          Decrypt <file> to -out <file> with -inkey <recipient curve seed> from -peerkey <sender curve public key>
    -out <file>           Output file for -seal and -open
    -inkey <file>         Input seed file
    -pubin <file>         Input public key file
    -peerkey <file>       Other party's public curve key for -seal and -open
    -sigfile <file>       Signature file
    -pubout               Output public key
    -idout                Output canonical key ID
    -pem                  Export key in standard PKIX/PKCS#8 PEM format
    -e                    Entropy file, e.g. /dev/urandom
    -pre <vanity>         Attempt to generate key ID with given prefix, e.g. nk -gen user -pre derek
    -maxpre <N>           Maximum attempts at generating the correct key prefix, default is 10,000,000
`)
}

func main() {
	var entropy = flag.String("e", "", "Entropy file, e.g. /dev/urandom")
	var keyFile = flag.String("inkey", "", "Input seed file")
	var pubFile = flag.String("pubin", "", "Input public key file")
	var peerFile = flag.String("peerkey", "", "Other party's public curve key file for -seal and -open")

	var signFile = flag.String("sign", "", "Sign <file> with -inkey <keyfile>")
	var sigFile = flag.String("sigfile", "", "Signature file")

	var verifyFile = flag.String("verify", "", "Verify <file> with -inkey <keyfile> or -pubin <public> and -sigfile <file>")

	var sealFile = flag.String("seal", "", "Encrypt <file> to -out <file> from -inkey <sender curve seed> to -peerkey <recipient curve public key>")
	var openFile = flag.String("open", "", "Decrypt <file> to -out <file> with -inkey <recipient curve seed> from -peerkey <sender curve public key>")
	var outFile = flag.String("out", "", "Output file for -seal and -open")

	var keyType = flag.String("gen", "", "Generate key for <type>, e.g. nk -gen user")
	var algName = flag.String("alg", "", "Algorithm for -gen: [ml-dsa-44|ml-dsa-65|ml-dsa-87|ed25519|xwing-ml-dsa-44|x25519] (defaults to ml-dsa-44/xwing-ml-dsa-44)")
	var pubout = flag.Bool("pubout", false, "Output public key")
	var idout = flag.Bool("idout", false, "Output canonical key ID")
	var pemOut = flag.Bool("pem", false, "Export key in standard PEM format")

	var version = flag.Bool("v", false, "Show version")
	flag.BoolVar(version, "version", false, "Show version")
	var vanPre = flag.String("pre", "", "Attempt to generate key ID with given prefix")
	var vanMax = flag.Int("maxpre", defaultVanMax, "Maximum attempts at generating the correct key prefix")

	log.SetFlags(0)
	log.SetOutput(os.Stdout)

	flag.Usage = usage
	flag.Parse()

	if *version {
		fmt.Printf("nk version %s\n", getVersion())
		return
	}

	// Create Key
	if *keyType != "" {
		pre := preForType(*keyType)
		alg := algForFlag(pre, *algName)
		if *pemOut && alg == nkeys.AlgXWingMLDSA44 {
			log.Fatalf("-pem is not supported for %s", alg)
		}
		var kp nkeys.KeyPair
		if *vanPre != "" {
			kp = createVanityKey(pre, alg, *vanPre, *entropy, *vanMax)
		} else {
			kp = genKeyPair(pre, alg, *entropy)
		}
		if *pemOut {
			privPEM, err := nkeys.PrivateKeyPEM(kp)
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", bytes.TrimSpace(privPEM))
			if *pubout {
				pubPEM, err := nkeys.PublicKeyPEM(kp)
				if err != nil {
					log.Fatal(err)
				}
				log.Printf("%s", bytes.TrimSpace(pubPEM))
			}
			if *idout || *vanPre != "" {
				id, err := kp.ID()
				if err != nil {
					log.Fatal(err)
				}
				log.Printf("%s", id)
			}
			return
		}
		seed, err := kp.Seed()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s", seed)
		if *idout || *vanPre != "" {
			id, err := kp.ID()
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", id)
		}
		if *pubout {
			pub, err := kp.PublicKey()
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", pub)
		}
		return
	}

	if *entropy != "" {
		log.Fatalf("Entropy file only used when creating keys with -gen")
	}
	if *algName != "" {
		log.Fatalf("-alg is only used when creating keys with -gen")
	}

	// Sign
	if *signFile != "" {
		sign(*signFile, *keyFile)
		return
	}

	// Verify
	if *verifyFile != "" {
		verify(*verifyFile, *keyFile, *pubFile, *sigFile)
		return
	}

	// Seal
	if *sealFile != "" {
		seal(*sealFile, *outFile, *keyFile, *peerFile)
		return
	}

	// Open
	if *openFile != "" {
		open(*openFile, *outFile, *keyFile, *peerFile)
		return
	}

	// Derive public key, ID, or PEM from seed or public key file
	if *keyFile != "" && (*pubout || *idout || *pemOut) {
		printFromSeed(*keyFile, *pubout, *idout, *pemOut)
		return
	}
	if *pubFile != "" && (*idout || *pemOut) {
		printFromPublic(*pubFile, *idout, *pemOut)
		return
	}

	usage()
}

func printFromSeed(keyFile string, pubout, idout, pemOut bool) {
	seed := readSeedFile(keyFile)
	defer wipeSlice(seed)
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		log.Fatal(err)
	}
	if pemOut {
		if kp.Algorithm() == nkeys.AlgXWingMLDSA44 {
			log.Fatalf("-pem is not supported for %s", kp.Algorithm())
		}
		if pubout {
			pemBytes, err := nkeys.PublicKeyPEM(kp)
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", bytes.TrimSpace(pemBytes))
		} else {
			pemBytes, err := nkeys.PrivateKeyPEM(kp)
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", bytes.TrimSpace(pemBytes))
		}
		if idout {
			id, err := kp.ID()
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s", id)
		}
		return
	}
	if idout {
		id, err := kp.ID()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s", id)
	}
	if pubout {
		pub, err := kp.PublicKey()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s", pub)
	}
}

func printFromPublic(pubFile string, idout, pemOut bool) {
	public := readPublicKeyFile(pubFile)
	kp, err := nkeys.FromPublicKey(string(public))
	if err != nil {
		log.Fatal(err)
	}
	if idout {
		id, err := kp.ID()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s", id)
	}
	if pemOut {
		if kp.Algorithm() == nkeys.AlgXWingMLDSA44 {
			log.Fatalf("-pem is not supported for %s", kp.Algorithm())
		}
		pemBytes, err := nkeys.PublicKeyPEM(kp)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s", bytes.TrimSpace(pemBytes))
	}
}

func sign(fname, keyFile string) {
	if keyFile == "" {
		log.Fatalf("Sign requires a seed key via -inkey <file>")
	}
	seed := readSeedFile(keyFile)
	defer wipeSlice(seed)
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		log.Fatal(err)
	}

	content, err := os.ReadFile(fname)
	if err != nil {
		log.Fatal(err)
	}

	sigraw, err := kp.Sign(content)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("%s", base64.RawURLEncoding.EncodeToString(sigraw))
}

func verify(fname, keyFile, pubFile, sigFile string) {
	if keyFile == "" && pubFile == "" {
		log.Fatalf("Verify requires a seed key via -inkey or a public key via -pubin")
	}
	if sigFile == "" {
		log.Fatalf("Verify requires a signature via -sigfile")
	}
	var err error
	var kp nkeys.KeyPair
	if keyFile != "" {
		seed := readSeedFile(keyFile)
		defer wipeSlice(seed)
		kp, err = nkeys.FromSeed(seed)
	} else {
		// Public Key
		public := readPublicKeyFile(pubFile)
		kp, err = nkeys.FromPublicKey(string(public))
	}
	if err != nil {
		log.Fatal(err)
	}

	content, err := os.ReadFile(fname)
	if err != nil {
		log.Fatal(err)
	}

	sigEnc, err := os.ReadFile(sigFile)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(sigEnc)))
	if err != nil {
		log.Fatal(err)
	}
	if err := kp.Verify(content, sig); err != nil {
		log.Fatal(err)
	}
	log.Printf("Verified OK")
}

// curvePair loads the local curve key pair and the peer's public key for -seal and -open.
func curvePair(op, keyFile, peerFile, local, peer string) (nkeys.KeyPair, string) {
	if keyFile == "" || peerFile == "" {
		log.Fatalf("%s requires the %s curve seed via -inkey and the %s public curve key via -peerkey", op, local, peer)
	}
	seed := readSeedFile(keyFile)
	defer wipeSlice(seed)
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		log.Fatal(err)
	}
	if alg := kp.Algorithm(); alg != nkeys.AlgX25519 && alg != nkeys.AlgXWingMLDSA44 {
		kp.Wipe()
		log.Fatalf("%s requires a curve seed, got %s", op, alg)
	}
	return kp, string(readPublicKeyFile(peerFile))
}

// seal writes the raw ciphertext to outFile. The ciphertext is binary, so it is
// written to a file rather than stdout, where a shell could alter it.
func seal(fname, outFile, keyFile, peerFile string) {
	if outFile == "" {
		log.Fatal("Seal requires -out <file>")
	}
	kp, recipient := curvePair("Seal", keyFile, peerFile, "sender", "recipient")
	defer kp.Wipe()

	content, err := os.ReadFile(fname)
	if err != nil {
		log.Fatal(err)
	}
	ct, err := kp.Seal(content, recipient)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(outFile, ct, 0600); err != nil {
		log.Fatal(err)
	}
}

// open reads a raw ciphertext written by -seal and writes the plaintext to
// outFile unchanged.
func open(fname, outFile, keyFile, peerFile string) {
	if outFile == "" {
		log.Fatal("Open requires -out <file>")
	}
	kp, sender := curvePair("Open", keyFile, peerFile, "recipient", "sender")
	defer kp.Wipe()

	ct, err := os.ReadFile(fname)
	if err != nil {
		log.Fatal(err)
	}
	pt, err := kp.Open(ct, sender)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(outFile, pt, 0600); err != nil {
		log.Fatal(err)
	}
}

func preForType(keyType string) nkeys.PrefixByte {
	keyType = strings.ToLower(keyType)
	switch keyType {
	case "user":
		return nkeys.PrefixByteUser
	case "account":
		return nkeys.PrefixByteAccount
	case "server":
		return nkeys.PrefixByteServer
	case "cluster":
		return nkeys.PrefixByteCluster
	case "operator":
		return nkeys.PrefixByteOperator
	case "curve":
		return nkeys.PrefixByteCurve
	default:
		log.Fatalf("Usage: nk -gen [user|account|server|cluster|operator|curve]\n")
	}
	return nkeys.PrefixByteUnknown
}

func algForFlag(pre nkeys.PrefixByte, algName string) nkeys.Alg {
	algName = strings.ToLower(strings.TrimSpace(algName))
	if algName == "" {
		if pre == nkeys.PrefixByteCurve {
			return nkeys.AlgXWingMLDSA44
		}
		return nkeys.AlgMLDSA44
	}
	// Accept short CLI aliases in addition to canonical nkeys.ParseAlg names.
	switch algName {
	case "mldsa44":
		algName = "ml-dsa-44"
	case "mldsa65":
		algName = "ml-dsa-65"
	case "mldsa87":
		algName = "ml-dsa-87"
	case "xwing", "x-wing":
		algName = "xwing-ml-dsa-44"
	}
	alg, err := nkeys.ParseAlg(algName)
	if err != nil {
		if pre == nkeys.PrefixByteCurve {
			log.Fatalf("Curve keys support -alg [xwing-ml-dsa-44|x25519] (got %q)", algName)
		}
		log.Fatalf("Unknown algorithm %q; expected [ml-dsa-44|ml-dsa-65|ml-dsa-87|ed25519]", algName)
	}
	if pre == nkeys.PrefixByteCurve {
		if alg != nkeys.AlgXWingMLDSA44 && alg != nkeys.AlgX25519 {
			log.Fatalf("Curve keys support -alg [xwing-ml-dsa-44|x25519] (got %q)", algName)
		}
		return alg
	}
	if !alg.CanVerify() {
		log.Fatalf("Unknown algorithm %q; expected [ml-dsa-44|ml-dsa-65|ml-dsa-87|ed25519]", algName)
	}
	return alg
}

func genKeyPair(pre nkeys.PrefixByte, alg nkeys.Alg, entropy string) nkeys.KeyPair {
	ef := rand.Reader
	if entropy != "" {
		r, err := os.Open(entropy)
		if err != nil {
			log.Fatal(err)
		}
		defer r.Close()
		ef = r
	}

	kp, err := nkeys.CreatePairWithRand(pre, alg, ef)
	if err != nil {
		log.Fatalf("Error creating %s (%s): %v", pre, alg, err)
	}
	return kp
}

type lockedReader struct {
	mu sync.Mutex
	r  io.Reader
}

func (l *lockedReader) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(p)
}

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

func isValidBase32Prefix(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(base32Alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

func vanityTarget(id string, alg nkeys.Alg) string {
	// Classical keys have 1 fixed role char (index 0); index 1 is in A..D.
	// PQ keys have fixed <Role>PQ<Param> + isID char (indices 0..4), so digest chars start at index 5.
	if alg == nkeys.AlgEd25519 || alg == nkeys.AlgX25519 {
		if len(id) > 1 {
			return id[1:]
		}
		return ""
	}
	if len(id) > 5 {
		return id[5:]
	}
	return ""
}

func createVanityKey(pre nkeys.PrefixByte, alg nkeys.Alg, vanity, entropy string, max int) nkeys.KeyPair {
	vanity = strings.ToUpper(vanity)
	if !isValidBase32Prefix(vanity) {
		log.Fatalf("Can not generate base32 encoded strings to match '%s'", vanity)
	}
	if (alg == nkeys.AlgEd25519 || alg == nkeys.AlgX25519) && !strings.ContainsRune("ABCD", rune(vanity[0])) {
		log.Fatalf("Vanity prefix %q cannot match %s key IDs (first character after role must be one of \"ABCD\")", vanity, alg)
	}

	var rr io.Reader = rand.Reader
	if entropy != "" {
		f, err := os.Open(entropy)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		rr = &lockedReader{r: f}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}

	var attempts atomic.Int64
	found := make(chan nkeys.KeyPair, 1)
	errCh := make(chan error, 1)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				if int(attempts.Add(1)) > max {
					return
				}
				kp, err := nkeys.CreatePairWithRand(pre, alg, rr)
				if err != nil {
					select {
					case errCh <- err:
						cancel()
					default:
					}
					return
				}
				id, err := kp.ID()
				if err != nil {
					continue
				}
				if strings.HasPrefix(vanityTarget(id, alg), vanity) {
					select {
					case found <- kp:
						cancel()
					default:
					}
					return
				}
			}
		}()
	}

	wg.Wait()
	select {
	case kp := <-found:
		return kp
	default:
	}
	select {
	case err := <-errCh:
		log.Fatalf("Error creating %s (%s): %v", pre, alg, err)
		return nil
	default:
		log.Fatalf("Failed to generate prefix after %d attempts", max)
		return nil
	}
}

func readSeedFile(filename string) []byte {
	return readKeyFileMatching(filename, func(line []byte) bool {
		return nkeys.Prefix(string(line)) == nkeys.PrefixByteSeed
	}, "seed")
}

func readPublicKeyFile(filename string) []byte {
	return readKeyFileMatching(filename, func(line []byte) bool {
		return nkeys.IsValidPublicKey(string(line))
	}, "public key")
}

func readKeyFileMatching(filename string, match func([]byte) bool, kind string) []byte {
	contents, err := os.ReadFile(filename)
	if err != nil {
		log.Fatal(err)
	}
	defer wipeSlice(contents)

	lines := bytes.Split(contents, []byte("\n"))
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 && match(trimmed) {
			key := make([]byte, len(trimmed))
			copy(key, trimmed)
			return key
		}
	}
	log.Fatalf("Could not find a valid %s", kind)
	return nil
}

func wipeSlice(buf []byte) {
	for i := range buf {
		buf[i] = 'x'
	}
}
