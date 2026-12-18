# Upgrading to `github.com/nats-io/nkeys` v1.0.0

This guide is for developers and coding agents upgrading Go repositories from `github.com/nats-io/nkeys` `v0.4.x` or `v0.5.x` to `v1.0.0`.

## Summary of Breaking Changes in v1.0.0

1. **Explicit `Alg` parameter on all key constructors and raw encoders**: No constructor silently chooses a default algorithm anymore. Every `Create*`, `FromRawSeed`, `Encode`, and `EncodeSeed` call now takes an explicit `nkeys.Alg`.
2. **All temporary `v0.5.x` `*WithAlg` functions removed**: Consolidated directly into the primary functions (`CreatePair`, `CreatePairWithRand`, `FromRawSeed`, `Encode`, `EncodeSeed`, `Decode`, `DecodeSeed`).
3. **Low-level `Decode` and `DecodeSeed` return `Alg`**:
   - `Decode(expectedPrefix PrefixByte, src []byte) (Alg, []byte, error)`
   - `DecodeSeed(src []byte) (PrefixByte, Alg, []byte, error)`
4. **`AlgUnknown` is now the zero value (`0`)**: An uninitialized `nkeys.Alg` (for example in an options struct) fails loudly with `ErrInvalidAlgorithm` instead of silently generating an Ed25519 key. Always use the named constants (`nkeys.AlgEd25519`, `nkeys.AlgMLDSA44`, `nkeys.AlgMLDSA65`, `nkeys.AlgMLDSA87`, `nkeys.AlgX25519`, `nkeys.AlgXWingMLDSA44`), never numeric literals.
5. **`nk` CLI defaults switched to post-quantum**: `nk -gen <role>` defaults to `ML-DSA-44` for signing roles and `X-Wing+ML-DSA-44` for `curve` (pass `-alg ed25519` or `-alg x25519` to keep legacy classical output in scripts).
6. **New helper**: `ParseAlg(s string) (Alg, error)` parses canonical `Alg.String()` names (case-insensitively, trimmed) into an `Alg`.
7. **Unchanged APIs**: `FromSeed`, `FromCurveSeed`, `FromPublicKey`, `FromPublicKeyPEM`, `FromPrivateKeyPEM`, `PublicKeyPEM`, `PrivateKeyPEM`, `CryptoPublicKey`, `CryptoSigner`, `Inspect`, `Algorithm`, `Prefix`, `SignatureAlgorithms`, `IDFromPublicKey`, `MatchPublicKeyToID`, `IsValid*`, `CompatibleKeyPair`, `ParseDecorated*`, `KeyPair` interface (unchanged since `v0.5.x`), and auth nonce `Context*` constants (`ContextClientAuthNonceV1`, `ContextLeafAuthNonceV1`, `ContextProxyAuthNonceV1`) are unchanged — they auto-detect the algorithm from the wire format. *(Note: `ContextJWTV2` from the retracted `v0.5.0` was removed in `v0.5.1`; RFC 9964 ML-DSA JWTs use empty context `""` via `Sign`/`Verify`.)*

## Full Signature Mapping (`<= v0.5.x` -> `v1.0.0`)

| `<= v0.5.x` | `v1.0.0` |
| --- | --- |
| `CreateUser()` | `CreateUser(alg Alg)` |
| `CreateAccount()` | `CreateAccount(alg Alg)` |
| `CreateServer()` | `CreateServer(alg Alg)` |
| `CreateCluster()` | `CreateCluster(alg Alg)` |
| `CreateOperator()` | `CreateOperator(alg Alg)` |
| `CreateCurveKeys()` | `CreateCurveKeys(alg Alg)` |
| `CreateCurveKeysWithRand(rr)` | `CreateCurveKeysWithRand(alg Alg, rr io.Reader)` |
| `CreatePair(prefix)` | `CreatePair(prefix PrefixByte, alg Alg)` |
| `CreatePairWithAlg(prefix, alg)` | `CreatePair(prefix PrefixByte, alg Alg)` |
| `CreatePairWithRand(prefix, rr)` | `CreatePairWithRand(prefix PrefixByte, alg Alg, rr io.Reader)` |
| `CreatePairWithAlgAndRand(prefix, alg, rr)` | `CreatePairWithRand(prefix PrefixByte, alg Alg, rr io.Reader)` |
| `FromRawSeed(prefix, rawSeed)` | `FromRawSeed(prefix PrefixByte, alg Alg, rawSeed []byte)` |
| `FromRawSeedWithAlg(prefix, alg, rawSeed)` | `FromRawSeed(prefix PrefixByte, alg Alg, rawSeed []byte)` |
| `Encode(prefix, src)` | `Encode(prefix PrefixByte, alg Alg, src []byte)` |
| `EncodeWithAlg(prefix, alg, src)` | `Encode(prefix PrefixByte, alg Alg, src []byte)` |
| `EncodeSeed(public, src)` | `EncodeSeed(public PrefixByte, alg Alg, src []byte)` |
| `EncodeSeedWithAlg(public, alg, src)` | `EncodeSeed(public PrefixByte, alg Alg, src []byte)` |
| `Decode(prefix, src) ([]byte, error)` | `Decode(prefix PrefixByte, src []byte) (Alg, []byte, error)` |
| `DecodeWithAlg(prefix, src) (Alg, []byte, error)` | `Decode(prefix PrefixByte, src []byte) (Alg, []byte, error)` |
| `DecodeSeed(src) (PrefixByte, []byte, error)` | `DecodeSeed(src []byte) (PrefixByte, Alg, []byte, error)` |
| `DecodeSeedWithAlg(src) (PrefixByte, Alg, []byte, error)` | `DecodeSeed(src []byte) (PrefixByte, Alg, []byte, error)` |

## Choosing the Target Algorithm

Before running rewrites, decide which algorithm policy fits the repository:

- **Drop-in classical compatibility (safest default for existing apps/tests)**: Use `nkeys.AlgEd25519` for signing keys (`User`, `Account`, `Server`, `Cluster`, `Operator`) and `nkeys.AlgX25519` for curve keys (`PrefixByteCurve`). Existing wire sizes, JWTs, and `xkv1` peers remain identical.
- **Trust-hierarchy inheritance (recommended for NATS tooling / JWT issuers)**: Derive child key algorithms from the parent signing key (`parentKP.Algorithm()`), e.g. `nkeys.CreateUser(accKP.Algorithm())` or `nkeys.CreatePair(prefix, parentKP.Algorithm())`.
- **Greenfield post-quantum opt-in**: Use `nkeys.AlgMLDSA44` (or `AlgMLDSA65` / `AlgMLDSA87`) for signing keys and `nkeys.AlgXWingMLDSA44` for curve keys (`xkv2`). Note that `xkv2` keys cannot interoperate with `xkv1` (`AlgX25519`) peers, and post-quantum `PublicKey()` strings are 2–4 KiB while `ID()` strings are compact (60–111 chars).

## Step 1: Upgrade Go Toolchain, Module & Run `gofmt -r`

`nkeys` `v1.0.0` requires **Go `1.27.0` or later** (for stdlib `crypto/mldsa` and `crypto/hpke`). Ensure `go.mod` targets Go 1.27+, then upgrade the module:

```bash
go get github.com/nats-io/nkeys@v1.0.0
```

Then run the deterministic `gofmt -r` rules below. **Order matters**: `PrefixByteCurve` rules must run **before** the generic `PrefixByte` rules so `PrefixByteCurve` gets a curve algorithm (`AlgX25519` / `AlgXWingMLDSA44`) instead of a signing algorithm (`AlgEd25519` / `AlgMLDSA44`).

### Option A: Preserve Classical Defaults (`AlgEd25519` / `AlgX25519`) and Consolidate `v0.5.x` `*WithAlg`

```bash
for rule in \
  'nkeys.CreatePairWithAlg(p, a) -> nkeys.CreatePair(p, a)' \
  'nkeys.CreatePairWithAlgAndRand(p, a, r) -> nkeys.CreatePairWithRand(p, a, r)' \
  'nkeys.FromRawSeedWithAlg(p, a, s) -> nkeys.FromRawSeed(p, a, s)' \
  'nkeys.EncodeWithAlg(p, a, s) -> nkeys.Encode(p, a, s)' \
  'nkeys.EncodeSeedWithAlg(p, a, s) -> nkeys.EncodeSeed(p, a, s)' \
  'nkeys.DecodeWithAlg(p, s) -> nkeys.Decode(p, s)' \
  'nkeys.DecodeSeedWithAlg(s) -> nkeys.DecodeSeed(s)' \
  'nkeys.CreateUser() -> nkeys.CreateUser(nkeys.AlgEd25519)' \
  'nkeys.CreateAccount() -> nkeys.CreateAccount(nkeys.AlgEd25519)' \
  'nkeys.CreateServer() -> nkeys.CreateServer(nkeys.AlgEd25519)' \
  'nkeys.CreateCluster() -> nkeys.CreateCluster(nkeys.AlgEd25519)' \
  'nkeys.CreateOperator() -> nkeys.CreateOperator(nkeys.AlgEd25519)' \
  'nkeys.CreateCurveKeys() -> nkeys.CreateCurveKeys(nkeys.AlgX25519)' \
  'nkeys.CreateCurveKeysWithRand(r) -> nkeys.CreateCurveKeysWithRand(nkeys.AlgX25519, r)' \
  'nkeys.CreatePair(nkeys.PrefixByteCurve) -> nkeys.CreatePair(nkeys.PrefixByteCurve, nkeys.AlgX25519)' \
  'nkeys.CreatePairWithRand(nkeys.PrefixByteCurve, r) -> nkeys.CreatePairWithRand(nkeys.PrefixByteCurve, nkeys.AlgX25519, r)' \
  'nkeys.FromRawSeed(nkeys.PrefixByteCurve, s) -> nkeys.FromRawSeed(nkeys.PrefixByteCurve, nkeys.AlgX25519, s)' \
  'nkeys.Encode(nkeys.PrefixByteCurve, s) -> nkeys.Encode(nkeys.PrefixByteCurve, nkeys.AlgX25519, s)' \
  'nkeys.EncodeSeed(nkeys.PrefixByteCurve, s) -> nkeys.EncodeSeed(nkeys.PrefixByteCurve, nkeys.AlgX25519, s)' \
  'nkeys.CreatePair(p) -> nkeys.CreatePair(p, nkeys.AlgEd25519)' \
  'nkeys.CreatePairWithRand(p, r) -> nkeys.CreatePairWithRand(p, nkeys.AlgEd25519, r)' \
  'nkeys.FromRawSeed(p, s) -> nkeys.FromRawSeed(p, nkeys.AlgEd25519, s)' \
  'nkeys.Encode(p, s) -> nkeys.Encode(p, nkeys.AlgEd25519, s)' \
  'nkeys.EncodeSeed(p, s) -> nkeys.EncodeSeed(p, nkeys.AlgEd25519, s)'
do
  gofmt -w -r "$rule" .
done
```

### Option B: Migrate Greenfield Calls Directly to Post-Quantum (`AlgMLDSA44` / `AlgXWingMLDSA44`)

Run the same loop, replacing `nkeys.AlgEd25519` with `nkeys.AlgMLDSA44` and `nkeys.AlgX25519` with `nkeys.AlgXWingMLDSA44` in the rules above (keep the `*WithAlg` consolidation rules identical so explicit algorithm calls stay untouched).

## Step 2: Manual / Agent Fixups That `gofmt -r` Cannot Do Safely

After running `gofmt -r`, run `go test -run=^$ ./...` and inspect every remaining compile error and edge case below:

1. **`Decode` and `DecodeSeed` return arity (`<= v0.5.x` callers)**:
   - `gofmt -r` cannot adjust LHS variable counts on multi-value assignments.
   - Update `raw, err := nkeys.Decode(prefix, src)` -> `alg, raw, err := nkeys.Decode(prefix, src)`.
   - Update `pre, raw, err := nkeys.DecodeSeed(src)` -> `pre, alg, raw, err := nkeys.DecodeSeed(src)`.
   - **Always inspect `alg` (do not discard it with `_`)**: In `v0.5.x`, `Decode`/`DecodeSeed` rejected PQ inputs with `ErrInvalidAlgorithm`; in `v1.0.0`, they decode both classical and PQ keys. Crucially, `Decode` does **not** distinguish full PQ public keys from 32-byte PQ hash IDs (`UPQ2...`, `APQ2...`, `XPQW...`) and does not check that a key or ID payload length matches the algorithm — discarding `alg` and checking only `len(raw) == 32` will silently accept a PQ hash ID as a raw Ed25519/X25519 key! Check `alg` explicitly (e.g., `if alg != nkeys.AlgEd25519`) or use `FromPublicKey`, `Inspect`, `IsValidPublic*Key`, or `IsValid*ID` when you need a validated key or ID.
2. **Dynamic `PrefixByte` variables and `PrefixBytePrivate`**:
   - The generic `nkeys.CreatePair(p) -> nkeys.CreatePair(p, nkeys.AlgEd25519)` rule (and `CreatePairWithRand`, `FromRawSeed`, `Encode`, `EncodeSeed`) will pass a signing algorithm when `p` is a variable rather than the literal `nkeys.PrefixByteCurve`.
   - Audit every call site where `p` is a variable that may equal `nkeys.PrefixByteCurve` at runtime, and branch:
     ```go
     alg := nkeys.AlgEd25519 // or nkeys.AlgMLDSA44
     if prefix == nkeys.PrefixByteCurve {
         alg = nkeys.AlgX25519 // or nkeys.AlgXWingMLDSA44
     }
     ```
   - Under Option B (PQ opt-in), also audit any `nkeys.Encode(nkeys.PrefixBytePrivate, raw)` call: the generic `Encode` rule tags it with `AlgMLDSA44`, which is wrong if `raw` is a 64-byte Ed25519 or 32-byte X25519 private key.
3. **Aliased or dot imports**:
   - If a file uses `import nk "github.com/nats-io/nkeys"`, re-run the `gofmt -r` rules replacing `nkeys.` with `nk.` on those files (or update those calls directly).
4. **Zero-value `Alg` in structs or maps (`v0.5.x` -> `v1.0.0`)**:
   - `AlgUnknown` is now `0` (previously `0xFF`, while `AlgEd25519` was `0`).
   - Search for any numeric `nkeys.Alg(0)` literals or code that relied on the zero value of `nkeys.Alg` meaning `AlgEd25519`.
   - Remove workarounds that previously needed pointers/booleans to distinguish "unset" from `AlgEd25519`: `if opts.Alg == nkeys.AlgUnknown` (or `opts.Alg == 0`) now cleanly means unset.
5. **Custom `KeyPair` interface implementations (upgrading from `<= v0.4.x`)**:
   - Since `v0.5.x`, `nkeys.KeyPair` includes 4 additional methods:
     - `ID() (string, error)`
     - `Algorithm() Alg`
     - `SignWithContext(input []byte, context string) ([]byte, error)`
     - `VerifyWithContext(input []byte, sig []byte, context string) error`
   - Update any test mocks or custom types implementing `nkeys.KeyPair`.
6. **Strict canonical Base32 & `PrefixByteCurve.String()` (upgrading from `<= v0.4.x`)**:
   - Wire validation functions (`Decode`, `IsValidEncoding`, `IsValidPublic*Key`, `IsValid*ID`) reject lowercase input, non-canonical trailing pad bits, and embedded whitespace/newlines.
   - `PrefixByteCurve.String()` returns `"curve"` (was `"x25519"` in `v0.4.x`).
   - Under Go's strict FIPS 140-3 mode (`GODEBUG=fips140=only`), `AlgX25519` key creation and custom entropy readers fail cleanly with an error; use `AlgXWingMLDSA44` and `nil`/`crypto/rand.Reader`.
7. **Shell scripts invoking `nk`**:
   - `nk -gen <role>` now defaults to `ML-DSA-44` (`X-Wing+ML-DSA-44` for `curve`). Add `-alg ed25519` or `-alg x25519` in scripts that expect classical 56-character public keys.

## Step 3: Verify

```bash
go mod tidy
go build ./...
go vet ./...
go test -race -count=1 ./...
```

Confirm no `WithAlg` references remain anywhere in the upgraded repository (`grep -rn 'WithAlg' .`).
