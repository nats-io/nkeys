# nk - NKeys utility program

[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

## SYNOPSIS

```bash
nk [-v] [-gen type] [-alg alg] [-sign file] [-verify file] [-sigfile sig] [-seal file] [-open file] [-out file] [-inkey keyfile] [-pubin keyfile] [-peerkey keyfile] [-pubout] [-idout] [-pem] [-e entropy] [-pre vanity] [-maxpre N]
```

## DESCRIPTION

The `nk` utility program generates post-quantum (`ML-DSA`, `X-Wing + ML-DSA-44`) and classical (`Ed25519`, `X25519`) NKeys, derives canonical key IDs, public keys, and standard PKIX/PKCS#8 PEM encodings, signs or verifies files, and encrypts or decrypts files with curve keys.

## COMMAND OPTIONS

`-v`

Show version.

`-gen type`

Create an NKey seed of the given type. Type can be **user**, **account**, **server**, **cluster**, **operator**, or **curve**.

`-alg alg`

Algorithm to use with `-gen`: **ML-DSA-44**, **ML-DSA-65**, **ML-DSA-87**, **Ed25519**, **X-Wing+ML-DSA-44**, or **X25519**.
- `-alg` takes an algorithm's name in any case, with or without separators (`ML-DSA-44`, `ml-dsa-44` and `mldsa44` are the same; `X-Wing`, `xwing` and `X-Wing+ML-DSA-44` name the composite curve key).
- Signing types (`user`, `account`, `server`, `cluster`, `operator`) default to **ML-DSA-44** (pass `-alg ed25519` for classical Ed25519, or `ML-DSA-65`/`ML-DSA-87` for higher PQ tiers).
- `curve` defaults to **X-Wing+ML-DSA-44** (pass `-alg x25519` for classical X25519).

`-sign file`

Sign the contents of `file` and print the URL-safe raw Base64 signature. Requires `-inkey`.

`-verify file -sigfile sig`

Verify `file` against the signature in `sig`. Requires `-inkey` or `-pubin`.

`-seal file`

Encrypt the contents of `file` to a recipient and write the raw ciphertext to the file named by `-out`. Requires `-inkey` with the sender's curve seed and `-peerkey` with the recipient's full public curve key. Both keys must use the same algorithm: `X-Wing+ML-DSA-44` keys produce an `xkv2` ciphertext and `X25519` keys an `xkv1` ciphertext.

`-open file`

Decrypt a raw ciphertext written by `-seal` and write the plaintext, unchanged, to the file named by `-out`. Requires `-inkey` with the recipient's curve seed and `-peerkey` with the sender's full public curve key. Fails if the ciphertext was changed or was not sealed by that sender.

`-out file`

Output file for `-seal` and `-open`, required by both. Ciphertexts are binary and are not encoded, so they are written to a file rather than standard output, where a shell could alter them.

`-inkey file`

Input seed file (used with `-sign`, `-verify`, `-seal`, `-open`, `-pubout`, `-idout`, or `-pem`).

`-pubin file`

Input full public key file (used with `-verify`, `-idout`, or `-pem`).

`-peerkey file`

The other party's full public curve key, as in OpenSSL's `pkeyutl -peerkey`: the recipient's key for `-seal`, the sender's key for `-open`.

`-pubout`

Output the full encoded public key (or PKIX public key PEM when combined with `-pem`). Note: when combined with `-gen`, the secret seed (or PKCS#8 private key PEM with `-pem`) is always printed first, followed by the public output. To export only a public key PEM for distribution, use `nk -inkey user.seed -pem -pubout` or `nk -pubin user.pub -pem`.

`-idout`

Output the canonical key ID (60-character SHA-256 hash ID for ML-DSA-44 and X-Wing+ML-DSA-44, 85-character SHA-384 for ML-DSA-65, 111-character SHA-512 for ML-DSA-87, or the 56-character public key for Ed25519/X25519).

`-pem`

Export keys in standard RFC 5280 PKIX (`PUBLIC KEY`) or RFC 5958 PKCS#8 (`PRIVATE KEY`, seed-only RFC 9881 for ML-DSA) PEM format. With `-gen`, prints the private key PEM first (plus the public key PEM if `-pubout` is also passed). With `-inkey`, prints the private key PEM by default or only the public key PEM if `-pubout` is passed. Supported for `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `Ed25519`, and `X25519` (not supported for composite `X-Wing+ML-DSA-44`).

`-e file`

Entropy source file for `-gen`, e.g. `/dev/urandom`.

`-pre vanity`

Attempt to generate a key whose canonical ID starts with the given vanity prefix (case-insensitive RFC 4648 Base32 characters). For post-quantum keys, matching starts immediately after the 5-character header (`<Role>PQ<Param><idChar>`). For classical Ed25519/X25519 keys, the first vanity character after the role must be one of `A`–`D`.

`-maxpre N`

Maximum attempts for `-pre` (default `10,000,000`).

## Examples

### Generate a Post-Quantum User KeyPair (Default `ML-DSA-44`)

Seeds start with `S`, followed by the role and PQ parameter (`SUPQ2…` for ML-DSA-44 user keys):

```bash
> nk -gen user > user.seed
> cat user.seed
SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2
```

Derive the compact canonical key ID (`-idout`) or full public key (`-pubout`) from the seed:

```bash
> nk -inkey user.seed -idout
UPQ2RSQ2A4EXFRD4A5SX6TABRQH7HDU5QEANGPMO5VNKNLFGAX64RPJW2JBQ

> nk -inkey user.seed -pubout > user.pub
```

You can also derive the canonical ID from a full public key file:

```bash
> nk -pubin user.pub -idout
UPQ2RSQ2A4EXFRD4A5SX6TABRQH7HDU5QEANGPMO5VNKNLFGAX64RPJW2JBQ
```

### Choose a Specific Algorithm

```bash
# Classical Ed25519 user key
> nk -gen user -alg ed25519 -pubout

# Higher post-quantum security tiers
> nk -gen operator -alg ml-dsa-87 -idout
> nk -gen account -alg ml-dsa-65 -idout

# Post-quantum XKey (X-Wing+ML-DSA-44, default) vs. classical X25519
> nk -gen curve -idout
> nk -gen curve -alg x25519 -pubout
```

### Export Standard PEM Format

```bash
# Export PKCS#8 private key PEM from a seed
> nk -inkey user.seed -pem > user.key.pem

# Export PKIX public key PEM from a seed or public key file
> nk -inkey user.seed -pem -pubout > user.pub.pem
> nk -pubin user.pub -pem > user.pub.pem
```

### Sign and Verify a File

```bash
> echo "Hello World!" > some.txt

> nk -sign some.txt -inkey user.seed > some.sig

> nk -verify some.txt -sigfile some.sig -inkey user.seed
Verified OK

> nk -verify some.txt -sigfile some.sig -pubin user.pub
Verified OK
```

### Encrypt and Decrypt a File

```bash
> nk -gen curve > alice.seed
> nk -inkey alice.seed -pubout > alice.pub
> nk -gen curve > bob.seed
> nk -inkey bob.seed -pubout > bob.pub

> echo "Hello Bob!" > some.txt

> nk -seal some.txt -out some.xk -inkey alice.seed -peerkey bob.pub

> nk -open some.xk -out some.out -inkey bob.seed -peerkey alice.pub
> cat some.out
Hello Bob!
```

### Generate a Vanity Key ID

```bash
> nk -gen user -pre nats
```

## License

Unless otherwise noted, the NATS source files are distributed
under the Apache Version 2.0 license found in the LICENSE file.
