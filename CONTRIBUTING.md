# Contributing

Start with a small, reproducible example or a description of the behavior
you want to change. For security issues, follow [SECURITY.md](SECURITY.md).
Use synthetic identities, messages and freshly generated disposable keys.

## Local checks

Use Go 1.26, Make, Git and Python 3.9 or newer. Run these commands from
the checkout root. The default checks require no running Vault, credentials
or Enterprise license.

```sh
go mod download
go mod verify
make build test vet race
make check-source
```

Stage files before running `make check-source` to include them in its
index checks. It checks local links, common credential markers, ignored
files and unexpected binaries. Always review the actual changes too.

The race detector requires a supported platform and a C compiler. Format
changed Go files with gofmt. When changing dependencies, update go.mod
and go.sum with go mod tidy and explain the change. Keep generated
executables, test outputs and credentials out of Git.

| Area | Additional checks |
| --- | --- |
| Certificate or message formats | `make interop` with Cargo and the [peer matrix](docs/compat.md) |
| Legacy interoperability | `VAULT_PGP_TEST_GPG=1 VPGP_GPG_TEST=1 go test -count=1 ./internal/cert ./internal/message` with GnuPG and agent tools |
| Cryptographic policy | `make fips-check module-check` and refusal tests |
| Vault integration | [Disposable smoke and Raft tests](docs/operations.md#reproduce-the-enterprise-drill) on a licensed local installation |
| Packaging | `make package verify-package` and the [release procedure](docs/release.md) |

## Pull requests

Describe changes to API responses, compatibility, policy defaults, storage
and upgrade behavior. Include a regression test and say which checks you
actually ran. Document remaining gaps. For changes to authorization or
cryptographic policy include a refusal case and a recovery case. Keep
unrelated refactoring separate. The Go client lives in `pkg/client`.
The plugin routes live in `internal/backend`, and OpenPGP certificate
and message handling live in `internal/cert` and `internal/message`.
