# Vault OpenPGP secrets engine

An external Go plugin for self-managed Vault Enterprise. Applications encrypt,
decrypt, sign and verify OpenPGP payloads through Vault. Keys are non-exportable by
default. Protected export requires explicit creation-time opt-in and a
separately authorized operation. The plugin runs without GnuPG, a keyserver
or a Transit mount.

**Development build v0.5.0-dev.** Tested on Vault Enterprise 2.2.2+ent. This is
a working implementation for evaluation. Production use needs independent
review, recovery drills and validation on the actual deployment topology.
The plugin has no FIPS validation.

## Start here

| Goal | Guide |
| --- | --- |
| Exchange a signed message | [CLI and Go examples](docs/examples.md) · [API reference](docs/api.md) |
| Evaluate peer support | [Interoperability matrix](docs/compat.md) · [Crypto policy](#crypto-policy) |
| Encrypt a file locally | [Pinned recipient and Go client](docs/client.md) |
| Deploy or upgrade | [Release verification](docs/release.md) · [Operations and recovery](docs/operations.md) · [ACL examples](examples/policies) |
| Measure capacity and failover | [30-minute soaks and elections](docs/soak-failover.md) · [Client retries](docs/client.md#go-client-failover-handling) |
| Review implementation limits | [Feature coverage](docs/plan-audit.md) · [Validation notes](docs/review.md) · [Security policy](SECURITY.md) |

## Build and test

Go 1.26 and Make are enough to build the plugin and run the default tests.
No Vault server or license is needed for this step.

```sh
git clone https://github.com/jeremymefford/vault-pgp-plugin.git
cd vault-pgp-plugin
make build test
```

The commands produce `bin/vault-plugin-secrets-pgp` and `bin/vault-pgp`.
Go applications import `github.com/jeremymefford/vault-pgp-plugin/pkg/client`
and supply their own authenticated Vault client.

## Try it locally

For a live test, supply a local Vault Enterprise executable and license.
The script also uses Bash, Python 3, jq, shasum and base64. It starts a
disposable dev server, creates temporary credentials and removes its test
directory on exit. Omit `--gpg` if GnuPG is unavailable.

```sh
VAULT_BIN=/absolute/path/to/vault \
VAULT_LICENSE_PATH=/absolute/path/to/license.hclic \
  ./scripts/smoke.sh --gpg
```

The default policy requires composite OpenPGP keys. The GnuPG exchange
uses a separate compatibility configuration in the disposable lab.

## Install on a test cluster

1. Build with `make build` for the local platform or `make linux` for AMD64
   and ARM64. Install the matching executable under the identical filename
   `vault-plugin-secrets-pgp` in the configured plugin directory on each
   node. Keep the directory and binary under operator control. Register the
   checksum of the actual installed binary. A single catalog registration
   assumes identical binaries on every node.
2. As a Vault administrator, run the following from a machine with the exact
   installed artifact, setting `binary` accordingly.

```sh
binary=bin/vault-plugin-secrets-pgp
digest=$(shasum -a 256 "$binary" | awk '{print $1}')
vault plugin register -sha256="$digest" -command=vault-plugin-secrets-pgp secret pgp
vault secrets enable -path=pgp pgp
vault read pgp/health
```

3. Keep the default `required` policy for new work. Grant separate,
   operation-specific ACLs. Keyring and role writers control which identities
   may be used by an application and are privileged administrators. Grant
   clients only the exact crypto routes they need.

```sh
vault write pgp/keys/receiver name_real=Receiver
printf 'sample' | base64 | tr -d '\n' | \
  vault write -field=ciphertext pgp/encrypt/receiver plaintext=- > message.asc
vault write -field=plaintext pgp/decrypt/receiver ciphertext=@message.asc | base64 -d
```

Use `decrypt-verify` for authenticated intake. Plain `decrypt` checks message
integrity but accepts unsigned input. Recipients should independently
authenticate exported certificate fingerprints.

## Upgrade behavior

**Upgrading from a version before v0.4 changes compatibility mounts.** The
[recovery-only policy](docs/api.md#recovery-only-profiles) starts with
`gnupg` and `legacy-rsa`, including on upgrades. No new keys, encryption,
signing or signer trust decisions are allowed with these profiles. Existing
data remains decryptable where the mount permits conventional decryption.
The usual export ACLs and private export restrictions still apply. Review
partner workflows and rotation schedules before installing this version.

## Crypto policy

| Profile | Primary and signing subkey | Encryption subkey |
| --- | --- | --- |
| `pqc-hybrid` (default) | ML-DSA-65 + Ed25519 | ML-KEM-768 + X25519 |
| `pqc-high` | ML-DSA-87 + Ed448 | ML-KEM-1024 + X448 |
| `gnupg` | v4 EdDSA | v4 Curve25519 ECDH |
| `legacy-rsa` | v4 RSA | v4 RSA, 3072 or 4096 bits (default 4096) |

Generated composite keys use [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html)
and v6 certificates. Composite messages require AES-256 and SEIPDv2 with
authenticated encryption. Generated keys prefer GCM. Imported certificates
can negotiate other supported AEAD modes. All recipient packets are checked.
A single traditional recipient would weaken the confidentiality of the whole
message. The backend rejects a mixed recipient set, including in compatibility mode.

| Mount policy | Intended scope |
| --- | --- |
| `required` | Composite generation and crypto operations only. Classical certificates can be inventoried and migrated. |
| `preferred` | Generate composite primaries. Conventional recovery is available with warnings, subject to mount policy. |
| `permissive` | Also allow explicit classical generation for profiles an operator has removed from the denylist. |

Place legacy integrations on a separate mount with separate ACLs. No
operation retries with a weaker key. The GnuPG 2.4 interop tests cover
classical messages. Both composite profiles passed two-way ciphertext and detached signature
exchange with [rPGP](scripts/interop/README.md) and the published RFC examples.
GnuPG 2.5.25 with its experimental RFC 9980 option rejected the Appendix A.3
signing algorithm. Keep GnuPG compatibility and composite-only workloads on
separate mounts.

## Contributing and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks. Report suspected
security issues [privately](SECURITY.md). Original code is available under
the [MIT license](LICENSE). [Third-party notices](THIRD_PARTY.md) cover
the RFC fixtures and dependencies. This is an independent project.
