# Third-party materials

The [MIT license](LICENSE) applies to the original plugin, client, tests,
documentation and tooling. Third-party materials keep their own licenses.

## OpenPGP examples

The two armored fixtures under `internal/message/testdata` contain a public
certificate and detached signature from [RFC 9980, Appendix A.3](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.3),
sections A.3.2 and A.3.4. The text edition's indentation was removed.
The [IETF Trust Revised BSD terms](internal/message/testdata/LICENSE)
accompany the fixtures. See the [Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/).
The optional encrypted-example test reads the published text separately.
Private examples are excluded from the checkout.

## Programs and dependencies

Release archives include `THIRD_PARTY_NOTICES.txt` with the Go runtime
license, patent notices and the top-level licensing files of the Go
modules linked into either executable. The package manifest identifies
versions and Go checksums for each executable separately. To retrieve
an exact module's source, run `go mod download -json module/path@version`
using the path and version in the manifest. The Dir field identifies
the extracted source. The Go distribution is available at [go.dev](https://go.dev/dl/).

The independent interoperability peers are test tools. Go, Cargo and
the optional [compatibility scripts](docs/compat.md) fetch their own
dependencies. Release archives contain neither Vault Enterprise nor
its license. Obtain Vault and any required license separately.

This independent project has no affiliation with or endorsement from
HashiCorp, IBM or the authors of the OpenPGP implementations it tests.
