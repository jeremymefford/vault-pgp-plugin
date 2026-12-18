# Independent OpenPGP exchange

Run `./scripts/interop/run.sh` from the project root with Go and Rust installed. Cargo fetches dependencies on the first run. This optional test builds [rPGP 0.22.1](https://docs.rs/crate/pgp/0.22.1) with its `pqc` feature in a temporary directory. The plugin and ordinary Go tests have no Rust dependency.

For both `pqc-hybrid` and `pqc-high`, each implementation generates its own fresh v6 key, validates the other certificate, verifies a detached signature from its peer, and decrypts the peer's AES-256 SEIPDv2 message. The tests compare the recovered plaintext to a fixed test string. Only binary public certificates, signatures and encrypted messages cross processes. The Go side calls the certificate and message packages directly. This test requires no Vault server, tokens or preexisting keys.

## Live Vault Enterprise mode

To repeat the exchange through a disposable Vault Enterprise cluster after
the restart drill, build the same peer and pass its absolute path. The Vault
controller gives the Rust process an empty environment. Only the controller
contacts Vault. The approval step uses a locally generated test identity.

```sh
make build
cargo build --locked --manifest-path scripts/interop/Cargo.toml --target-dir "$PWD/bin/rust"
RPGP_CHECK="$PWD/bin/rust/debug/rpgp-check" \
  VAULT_BIN=/opt/vault/bin/vault VAULT_LICENSE_PATH=/etc/vault.d/license.hclic \
  python3 -I scripts/raft_test.py
```
