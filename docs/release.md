# Build, verify and install a release

This development release targets self-managed Vault. The build produces one
archive per platform containing the external secrets plugin and the
`vault-pgp` client. The client belongs on an operator or application machine.
Only the plugin executable belongs in Vault's plugin directory.

## Build from source

Use a clean checkout with Go 1.26.6 and Python 3.9 or later. Run the checks
before distributing any build. Rust and Cargo are needed for the independent
interoperability check. The offline subkey tests use disposable GnuPG homes.

```sh
go mod download
go mod verify
make vet test race
VAULT_PGP_TEST_GPG=1 VPGP_GPG_TEST=1 go test -count=1 ./internal/cert ./internal/message
make interop
python3 -I -B scripts/package-release.py
python3 -I -B scripts/package-release.py --verify
```

The version comes from `internal/backend/backend.go`. For `v0.5.0-dev` the output
directory is `bin/release/v0.5.0-dev/`. Use `--out PATH` for a different
directory. Each run replaces matching archives and the checksum file in that
directory. Choose a fresh directory for each release candidate.

| Target | Archive |
| --- | --- |
| Linux x86-64 | `vault-pgp-v0.5.0-dev-linux_amd64.tar.gz` |
| Linux ARM64 | `vault-pgp-v0.5.0-dev-linux_arm64.tar.gz` |
| macOS Apple silicon | `vault-pgp-v0.5.0-dev-darwin_arm64.tar.gz` |

Each archive includes `manifest.json` with the target, version, Go toolchain,
SHA-256 per executable and linked Go modules with versions and Go checksums.
The tracked [release file list](../scripts/release-files.txt) enumerates
the documentation and examples included in every archive. Update the list
when adding public package files. The archives carry the project MIT license, attribution for RFC examples
and a generated `THIRD_PARTY_NOTICES.txt` for the Go runtime and linked
modules. Packaging needs the matching Go toolchain and dependency sources.
The bundled `go.mod` and `go.sum` describe the source dependency set.
The inner `SHA256SUMS` covers both programs, the manifest, usage guides and
examples. The outer `SHA256SUMS` covers all three archives.

For reproducibility, hold source and documentation bytes, Go toolchain,
Python, zlib and build environment constant. The script disables cgo,
workspace overrides and VCS stamping, trims paths and fixes archive order,
permissions, owner IDs and timestamps. To compare runs, use two empty output
directories and compare their outer checksum files with `cmp`. CI does this
after tests and retains the verified set as a workflow artifact. Publication,
signing and deployment are separate operator actions.

To exercise packaging with existing binaries, use `--bin-dir PATH` pointing
to a copy of the programs and their `SHA256SUMS` from `make checksums`. Files
use the Makefile's platform suffix or the unsuffixed host name. All three
targets must be present. The packager checks input hashes, Go build metadata
and the plugin version marker. For a packaging fixture only, `--version`
can identify a previous binary version. The included documentation still
comes from the working tree. Use clean source builds for distribution.

## Verify the downloaded files

Obtain the expected outer SHA-256 values from a trusted release channel.
An archive and a checksum list fetched together do not establish publisher
identity. Verify the downloaded outer list against the trusted values before
extracting. The following example assumes all three archives are present
in an otherwise empty download directory.

```sh
set -eu
shasum -a 256 -c SHA256SUMS
mkdir unpacked
tar -xzf vault-pgp-v0.5.0-dev-linux_amd64.tar.gz -C unpacked
cd unpacked
shasum -a 256 -c SHA256SUMS
```

## Install on a self-managed test cluster

Use the same binary bytes on every eligible Vault server. The Vault catalog
stores one checksum per registration, so a mixed-architecture cluster cannot
share this registration across different binaries. Stage the Linux binary
on each host from the verified extraction directory using an authorized
administrator account.

```sh
install -d -m 0755 /opt/vault/pgp-plugins
install -m 0755 vault-plugin-secrets-pgp /opt/vault/pgp-plugins/vault-plugin-secrets-pgp
```

Merge [plugin.hcl](../examples/deploy/plugin.hcl) into the existing Vault
configuration. The examples mount that host directory read-only at
`/vault/pgp-plugins`. Use them with an existing server configuration, TLS,
storage, seal settings and access controls. Ensure the server user can
execute the plugin and cannot modify the directory or binary. Keep the
temporary socket directory writable by Vault.

- **Kubernetes**. Adapt the [StatefulSet patch](../examples/deploy/kubernetes.yaml)
  to the workload and container names. The patch assumes the cluster permits
  a read-only hostPath and each scheduled node has the verified binary.
- **Nomad**. Merge the [client volume](../examples/deploy/nomad-client.hcl)
  on each eligible client and the [group and task fragments](../examples/deploy/nomad.hcl)
  into the existing Vault job.
- **Docker Compose**. Combine the [override](../examples/deploy/docker-compose.yaml)
  with the existing Compose file. Review the result using
  `docker compose -f compose.yaml -f examples/deploy/docker-compose.yaml config`
  from the checkout.

Roll out the server configuration using the cluster's established procedure,
preserving quorum. Compare installed plugin hashes on every node. From an
authenticated Vault administrator session in the verified extraction
directory, register the executable's digest and enable a **new** mount.

```sh
digest=$(shasum -a 256 vault-plugin-secrets-pgp | awk '{print $1}')
vault plugin register -sha256="$digest" -command=vault-plugin-secrets-pgp secret pgp
vault secrets enable -path=pgp pgp
vault read pgp/health
```

For an existing mount, retain a tested backup and the previous plugin and
checksum. Stage the new binary before changing the catalog. Reload the plugin
through the operator's upgrade procedure and verify health, decryption of a
known test fixture and a new round trip. Preserve the mount. Review storage
compatibility before any downgrade. See the [operations guide](operations.md)
and [API reference](api.md).

## Linux smoke test

The [Linux runner](../scripts/linux-smoke.sh) executes in a temporary
container with a read-only root, a writable temporary filesystem and
external networking disabled. It starts a local Enterprise dev server on
container loopback. Mount a verified Enterprise executable at
`/work/vault`, the matching Linux plugin at
`/plugins/vault-plugin-secrets-pgp`, this script at `/work/smoke.sh`
and the local Enterprise license at `/work/license`, all read-only.
Run `bash /work/smoke.sh` in a trusted Ubuntu image with Bash, awk,
grep and coreutils available. Keep the container disposable.

The ARM64 test ran on an ARM64 Linux VM. The same VM ran both AMD64
executables under emulation. Neither test measures production Linux
performance. The runner checks mounting, both composite profiles,
rotation, reload, previous ciphertext and signatures, an authenticated
role and the conventional key creation restriction.


## Public repository checklist

1. Verify the Git author identity and staged source with `git diff --cached --check`
   and `make check-source`. Review the file list and history before pushing.
   The local marker check is limited to common patterns in the index.
2. Use a clean checkout for release builds. Keep historical benchmark
   reports tied to their original checksums. The public module path changes
   binary hashes even when application behavior stays the same.
3. Before making the repository public, review access and Actions permissions.
   Enable [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
   when available and verify the private contact route. Require passing CI on main.
4. Publish only reviewed, versioned artifacts with a trusted checksum or
   signature channel. Never distribute a test cluster, Enterprise binary,
   license, private fixture or unreviewed workflow artifact.
