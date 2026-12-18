# Security policy

## Report privately

For a suspected security issue, use [GitHub private vulnerability reporting](https://github.com/jeremymefford/vault-pgp-plugin/security/advisories/new)
when available. If the form is unavailable, contact the [maintainer](https://github.com/jeremymefford)
through a private channel listed on the profile, or open a public issue
asking only for a private contact method. Keep the details private.

Include the affected revision, operating system, Vault and Go versions,
profile, expected behavior and a minimal reproduction using disposable
keys and synthetic data. Omit tokens, secrets, private key material, real
messages, audit logs, snapshots, licenses, production addresses and customer
identifiers. If sensitive data has already been exposed, follow your
organization's incident process immediately.

## Support and limits

This is development software. Reports against the current main branch are
welcome. There is no supported stable release, guaranteed response time,
independent cryptographic audit or FIPS validation. Review the
[implementation checks](docs/review.md) and [deployment limits](docs/operations.md)
before evaluating it.

Treat the plugin executable, catalog administrators, keyring and role
administrators, storage backups and build pipeline as trusted. A caller
permitted to decrypt can receive plaintext. Restrict access by operation
and resource, keep audit protections enabled and verify peer fingerprints
out of band. Use authenticated decryption when sender identity matters.
See [sample policies](examples/policies) and the [API reference](docs/api.md).
