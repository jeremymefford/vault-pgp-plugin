# OpenPGP compatibility results

Each **Pass** covers both directions with the listed profile. Each side generates its own disposable key, reads the other side's binary public certificate, verifies a detached signature over a known byte string, and decrypts the other side's message. Both sides compare the recovered bytes with the original. The Go side uses the plugin's `internal/cert` and `internal/message` packages directly. The two composite profiles require the plugin's strict message checks. No Vault token or existing key is needed.

| Peer tested | `gnupg` | `legacy-rsa` | `pqc-hybrid` | `pqc-high` |
| --- | --- | --- | --- | --- |
| OpenPGP.js 6.3.3 on Node 24.1.0 | Pass | Pass | Untested | Untested |
| GopenPGP 3.5.2 | Pass | Pass | Pass | Pass |
| Sequoia OpenPGP 2.6.0 | Pass | Pass | Pass | Pass |
| Bouncy Castle Java 1.87 on Temurin 21.0.13.1+2 | Pass | Pass | Pass | Pass |
| GnuPG 2.2.44 | Pass | Pass | Untested | Untested |
| [rPGP 0.22.1](../scripts/interop/README.md) | Untested | Untested | Pass | Pass |

The classical profiles exercise v4 Ed25519Legacy with Curve25519 ECDH and RSA-3072, respectively. Bouncy Castle requires selecting the legacy Ed25519 and X25519 encodings explicitly for this test. Its default v4 `classicKey` output failed the plugin's certificate import check. RSA-4096 was outside this matrix.

The v6 exchanges cover ML-DSA-65+Ed25519 with ML-KEM-768+X25519 and ML-DSA-87+Ed448 with ML-KEM-1024+X448. GopenPGP uses the same `go-crypto` 1.5.2 implementation as the plugin. Its results demonstrate high-level API compatibility. Sequoia, Bouncy Castle and rPGP provide independent implementations. The Sequoia test enables the experimental, variable-time Rust backend solely for disposable interoperability checks.

These results apply to the named versions, encodings and operations. They do not establish support for every certificate variant, private-key exchange, revocations, inline signatures, application trust policy, FIPS validation or Vault transport. An untested entry makes no claim about peer support.

## Reproduce a row

From the repository root, run the command for the desired peer. Use a disposable build environment with Go, Bash and the corresponding toolchain. The Java test expects Java 21 and `javac` on `PATH`. The Rust tests use Cargo. The GnuPG test requires a matching `gpg`, `gpgconf` and `gpg-agent` in the selected directory and permission to open local agent sockets.

```sh
./scripts/compat/run.sh openpgpjs
./scripts/compat/run.sh gopenpgp
./scripts/compat/run.sh sequoia
./scripts/compat/run.sh bouncycastle
GPG_BINDIR=/absolute/path/to/gnupg-2.2.44/bin ./scripts/compat/run.sh gnupg
./scripts/interop/run.sh
```

The [compatibility runner](../scripts/compat/run.sh) checks the npm archive's SHA-512 and Maven jars' SHA-256 before use. Go uses a nested module with its own checksums. Sequoia uses a locked Cargo project. Build tools can populate their normal caches. The tests write exchange files in temporary directories and run the peers with a fresh home. The GnuPG test creates a separate keyring and stops its own agent on exit. Its test-only trust override applies only to the newly imported recipient in that keyring.

## Additional live Vault checks

The Enterprise smoke test used GnuPG 2.4.8 for two-way classical Curve25519 exchange, complete protected secret import, offline subkey refresh, RSA-4096 public import, decryption by Vault of a GnuPG RSA message and verification by GnuPG of a Vault RSA signature. The earlier 2.5.25 run covered classical Curve25519 exchange and offline subkeys. The experimental 2.5.25 composite import rejected the RFC example’s signing algorithm. See the [validation record](review.md#interoperability-limits-and-remaining-work). The rPGP row also ran against the live Vault API in the earlier integration drill.
