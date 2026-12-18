# HTTP API

Paths below are relative to `/v1/pgp/`. Use GET for read, POST or PUT for
write, LIST for collections and DELETE where specified. Vault wraps normal
results in `data`. Names start with a letter or digit and contain at most 64
ASCII letters, digits, underscores, dots and hyphens. Path names are
authoritative. Fields not in the route schema are rejected.

## Control and inventory

| Path | Methods | Fields or results |
| --- | --- | --- |
| `health` | read | Plugin version, schema, mount policy, Go FIPS mode and module version |
| `capabilities` | read | Profiles, limits and export availability |
| `config` | read, write | `pqc_mode`, optional `revision` |
| `config/crypto-policy` | read, write | Effective mount policy and configurable limits, with optional `revision` on write |
| `inventory` | read | Sorted metadata page. Optional `limit` 1–1000, default 1000. Pass `next` as `after` until empty. |
| `fingerprints/:fingerprint` | read | `matches` for a full current primary fingerprint. Run maintenance for upgraded mounts. |
| `maintenance/rebuild` | write | Administrator migration, index rebuild and orphan cleanup. Same cursor, default and maximum 100. |
| `keys`, `keyrings`, `roles` | list | Resource names |
| `inspect` | write | Parse one `public_key` without persisting it |
| `inspect/message` | write | Inspect `ciphertext` packet metadata. The result is unauthenticated. |

Use neutral names. Vault LIST permissions disclose all names in a collection.
Only administrators should be able to read the full inventory.

### Mount policy

Both configuration routes share a revision. Configure the default composite
profile with `default_profile=pqc-hybrid` or `pqc-high`. The default
`pqc_mode=required` enforces AES256, composite signatures for signing and
verification, and composite recipients. Plain decryption still accepts
unsigned messages. In `preferred` or `permissive`, configure
`allow_legacy_encryption`, `allow_legacy_decryption`,
`require_pqc_signatures` and `minimum_symmetric_cipher` (AES128 or AES256).
Review the effective settings again after a mode change. Both
`allow_classical_fallback` and `allow_mixed_recipients` are fixed false.

The positive integer limits `max_plaintext_bytes`, `max_message_bytes`,
`max_certificate_bytes`, `max_recipients` and `max_bulk_certificates`
default to their ceilings of 4194304, 8388608, 262144, 32 and 50.
Account for OpenPGP overhead and base64 expansion separately. Smaller
ceilings can block existing workflows. Test historical decryption first.

### Recovery-only profiles

`config/crypto-policy` accepts `recovery_only_profiles` as a JSON list or a
comma-separated list of distinct, exact profile names. The default is
`["gnupg","legacy-rsa"]`. A stored config from an earlier version inherits
this default. A change to `pqc_mode` alone cannot clear it. An omitted field
preserves the current list. An explicit empty JSON array clears the restriction.
Restrict policy writes to trusted operators. Use a revision on every change.

| Operation for a listed profile | Result |
| --- | --- |
| Create a key or select the profile as a replacement | Refused, including for an implicit default profile |
| Add a subkey, rotate a pair, enable a schedule or issue new identity or expiration signatures | Refused. Previously scheduled jobs skip generation while the restriction holds. |
| Encrypt, sign or verify as trusted | Refused on direct, keyring, role, historical, batch, embedded and cleartext paths as applicable. A single listed recipient blocks the entire encryption. |
| Plain decryption, keyring decryption, bounded batch decryption and historical recovery | Permitted only where existing ACLs, lifecycle state, trust rules, cipher requirements and mount mode allow. Conventional keys remain ineligible in required mode. |
| Re-encryption | A listed source can decrypt unsigned input for an eligible destination. Listed destinations are refused. Existing downgrade protections remain. |
| Import existing certificates or protected keys, inspect, distribute revocations, disable or retire | Available subject to the original lifecycle rules. The restriction follows the profile regardless of key name, identity or import method. |
| Export | Public export stays available. Protected private export still requires creation-time opt-in, an active eligible primary, matching pin, passphrase and its own ACL. |

Use `keys/:name`, `inventory` or `keys/:name/pqc-status` to read
`recovery_only` and `policy_revision`. The two global legacy flags are
additional gates. Neither overrides the list. An application requiring
verified intake should keep its `decrypt-verify` grant and migrate senders
to an approved signing identity. Granting plain decryption would remove the
sender-authentication requirement.

For an existing compatibility mount, this example permits conventional
decryption, prevents new conventional encryption and leaves composite
generation as the default. Check the effective settings after writing.

```sh
rev=$(vault read -field=revision pgp/config/crypto-policy)
vault write pgp/config/crypto-policy revision="$rev" pqc_mode=preferred \
  allow_legacy_decryption=true allow_legacy_encryption=false \
  require_pqc_signatures=true recovery_only_profiles=gnupg,legacy-rsa
vault read pgp/config/crypto-policy
```

The list can also contain either composite profile. Choose an available
`default_profile` when retiring a composite. Disable obsolete schedules
explicitly before lifting a restriction, as overdue rotation can resume.
The plugin cannot control external uses of previously exported public or
private material. The bundled file client checks the flag and policy
revision before publishing.

## Keys and certificates

| Path | Methods | Fields or effect |
| --- | --- | --- |
| `keys/:name` | read, write | Create once with optional `name_real`, `email`, `profile`, RSA `bits`, `expiration`, `rotation_period`, `exportable`. Read returns metadata only. |
| `keys/:name/config` | write | Configure the [six rotation settings](lifecycle.md#schedule-automatic-rotation), also accepted at creation. |
| `keys/:name/versions` | read | Generation, action, primary fingerprint, profile and timestamp, plus `private_material_present` by primary |
| `keys/:name/pqc-status` | read | Profile, policy eligibility, management state, storage sizes, `near_storage_limit` at 80% and `rotation_overdue` |
| `keys/:name/subkeys` | read, write | List fingerprints, usage, selection and validity. Add one with `usage=sign` or `usage=encrypt` and optional `expiration`. |
| `keys/:name/identities` | read, write | List user IDs or add `name_real` and `email` |
| `keys/:name/identities/revoke` | write | Revoke the exact `identity` string. Revoked IDs remain in the certificate. |
| `keys/:name/identities/:id/revoke` | write | Revoke using the SHA-256 identity ID in the `ids` map |
| `keys/:name/subkeys/:fingerprint/expire` | write | Set `expiration` from subkey creation, zero clears |
| `keys/:name/subkeys/:fingerprint/revoke` | write | Revoke a subkey with optional `reason` |
| `keys/:name/expire` | write | Set `expiration` relative to primary creation, zero removes expiration |
| `keys/:name/rotate` | write | Replace the selected signing and encryption pair. Retain old subkeys. |
| `keys/:name/rotate-primary` | write | Create a fresh identity with a new fingerprint. Supply identity and lifetime again. Defaults to hybrid unless already high. High cannot be downgraded. Rotation schedule persists and export permission resets. |
| `keys/:name/retire-primary` | write | Require historical `generation`, matching `expected_fingerprint` and current `revision`. Remove the private material of that replaced primary across all its subkey generations. |
| `keys/:name/migrate` | write | Primary replacement restricted to a composite destination |
| `keys/:name/disable`, `enable` | write | Suspend or restore normal use of an active key |
| `keys/:name/distrust`, `approve` | write | Block trust or approve pending or distrusted material using `expected_fingerprint` |
| `keys/:name/revoke` | write | Cryptographic revocation. Omit `subkey` to revoke the primary or give a full subkey fingerprint. Optional `reason`. |
| `keys/:name/archive` | write | Archive a disabled or revoked key |
| `keys/:name/destroy` | write | Requires archived state and `expected_fingerprint`. Purges private material and archived primary records. Preserves current public material and a tombstone. |
| `export/public/:name` | read | Returns armored `public_key` and fingerprint. Optional `generation` selects a primary. |
| `import/public/:name` | write | `public_key`, optional `expected_fingerprint` |
| `import/private/:name` | write | Protected `private_key`, `passphrase`, optional `expected_fingerprint` and `exportable` |
| `export/private/:name` | write | Current active exportable key only. Require `expected_fingerprint` and a 16–4096 byte `passphrase`. Returns protected armored `private_key`. |
| `import/subkeys/:name` | write | GnuPG v4 offline primary export. Protected `private_key`, `passphrase`, optional `expected_fingerprint`. |
| `import/refresh-subkeys/:name` | write | Complete replacement of that offline subkey set. Require `private_key`, `passphrase`, `expected_fingerprint` and `revision`. |
| `import/keyring` | write | Stage one public bundle supplied as `public_key`. Returns `keys`, `fingerprints`, `created` and `unchanged`. |
| `import/update/:name` | write | Refresh a public-only certificate with a complete signed `public_key` snapshot |
| `export/revocation/:name` | write | Issue a detached primary `revocation` without applying it. Protect this output. |
| `import/revocation/:name` | write | Verify and apply a detached `revocation` |

Actions on existing records accept optional integer `revision` for optimistic
concurrency. Creation never overwrites a key. Rotation and adding subkeys advance generation. Retirement writes only the selected history record and leaves the current revision unchanged.
A revision changes on every write. Durations use Vault seconds or duration
strings such as `180d`, capped at ten years. No scheduled rotation or expiry is
configured by default. Distribute refreshed public certificates to partners
after rotation or revocation. Local disablement cannot recall external copies.

Imports default to armor. Set `format=binary` for base64 OpenPGP bytes. Supply
one supported certificate except on bundle endpoints. Third-party certifications,
secret stubs outside the offline-primary endpoints,
mixed algorithm suites, and partially unprotected private keys are rejected.
Passphrases should travel via a TLS-protected request body, never command-line
arguments. Without an independently checked full primary fingerprint the key
is pending. Supplying a matching `expected_fingerprint` activates it immediately,
so restrict import permissions to trusted operators. A cryptographic revocation
takes precedence. An import under a different name is a separate record with
independent lifecycle state.

Set `exportable=true` only at creation or protected full import. The flag
cannot be enabled later. Use a random passphrase with high entropy. Exports
use Argon2 for v6 and iterated salted SHA-256 for GnuPG v4. An offline primary
cannot issue certifications, generate subkeys, rotate, set a rotation schedule
or export private keys. Its offline owner must supply new protected exports
including earlier subkeys. See [operations](operations.md).

Bundle import accepts 1–50 distinct public certificates in one block, up to
12 MiB encoded and 8 MiB decoded. New keys use uppercase primary fingerprints
as names and are pending or revoked. This operation never approves certificates
or changes ring membership. The plugin validates the entire bundle before
saving. An interrupted save can leave staged records. Replaying the identical
bundle skips identical pending or revoked records and refuses conflicting ones.

## Keyrings and roles

| Path | Methods | Fields or effect |
| --- | --- | --- |
| `keyrings/:name` | read, write, delete | Replace the complete `recipients`, `signers`, `decryptors` lists of key names. Maximum 32 per usage. Optional private `default_signer`. |
| `keyrings/:name/members/:member` | write, delete | Replace a member's `usage` list of `encrypt`, `verify`, `decrypt` or remove the member |
| `keyrings/:name/import` | write | Stage a public bundle by fingerprint using `public_key`, optional `format` and `revision`. Creates the ring if missing. Up to 50 staged entries. |
| `keyrings/:name/changes` | read | Last 32 recorded actions with revision, Unix time and recipient fingerprints |
| `keyrings/:name/search` | write | Case-insensitive `query` across names, user IDs, fingerprints and key IDs. Discovery only. |
| `keyrings/:name/export` | read | One armored `public_key` block containing the unique public certificates |
| `keyrings/:name/pqc-status` | read | Composite membership and stale fingerprint report |
| `roles/:name` | read, write, delete | Replace `keyring`, `signing_key` and/or `decryption_key` |

Lists accept JSON string arrays or comma-separated names. A ring stores full
fingerprints. A role binds to a specific ring write and specific private key
fingerprints. Membership writes require a fresh role write.
Staging alone leaves roles unchanged. Approve pending certificates using
their independently verified fingerprints, then add the desired usages.
A role can snapshot the ring default with `use_default_signer=true` instead
of supplying `signing_key`. For authenticated intake, set
`minimum_valid_signatures` to the required number of distinct approved
primary signers (default one, maximum 32). All supplied signatures must
verify. The outbound role signs with a single key. Primary replacement
requires reapproval in dependent rings and roles. A subkey rotation preserves
the primary binding. Ring use fails closed if any binding has become stale.

## Payload operations

All operations use write. Plaintext and signing inputs are base64. The default
`format=armor` uses OpenPGP text for ciphertext and signatures.
`format=binary` uses base64 of binary OpenPGP packets.

| Path | Input | Output |
| --- | --- | --- |
| `encrypt/:key`, `encrypt-keyring/:ring` | `plaintext` | `ciphertext` |
| `decrypt/:key`, `decrypt-keyring/:ring` | `ciphertext` | `plaintext`, `recipient`, `signed`, `verified`, `signer` |
| `sign/:key` | `input` | Detached `signature` |
| `verify/:key`, `verify-keyring/:ring` | `input`, `signature` | `valid`, signer fingerprint when valid |
| `sign-embedded/:key`, `sign-cleartext/:key` | `input` | Signed `message` |
| `verify-embedded/:key`, `verify-keyring-embedded/:ring` | `message` | `valid`, plus `plaintext` and `signer` only after verification |
| `verify-cleartext/:key`, `verify-keyring-cleartext/:ring` | Printable `message` | Same verified result, LF endings |
| `verify-history/:key` | `input`, `signature`, `generation`, `expected_fingerprint` | Verify using the last stored public certificate for a pinned primary. |
| `sign-encrypt/:role` | `plaintext` | `ciphertext` signed by the role key for the ring recipients |
| `decrypt-verify/:role` | `ciphertext` | Plaintext only after integrity and trusted signature checks. Every signature must pass. |
| `reencrypt/:role` | `ciphertext` | Ciphertext for ring recipients. Rejects signed input and composite-to-classical downgrades. |
| `recover/:key` | `ciphertext`, `expected_fingerprint`, optional `generation` | Restricted historical decryption for active or archived records. Revoked material remains excluded. |

On a compatibility mount only, explicitly set `allow_passphrase=true`
to enable the separate `passphrase/encrypt` and `passphrase/decrypt` writes.
Use the regular plaintext and ciphertext fields plus a high-entropy
`passphrase` of 16–4096 bytes. The [symmetric profile](../internal/message/passphrase.go)
uses a single v6 SKESK with Argon2id (64 MiB, three passes, four lanes),
AES-256 GCM and one unsigned, uncompressed literal. It provides no sender
authentication. Switching to required mode disables it.

Cleartext routes always use the printable OpenPGP framework and accept no
`format`. Input must be UTF-8 with LF or CRLF, no trailing spaces or tabs,
and no ambiguous control characters. Use embedded signing to preserve arbitrary
bytes. Binary embedded verification accepts one signature and optional ZIP
or ZLIB compression.

For `batch/encrypt/:key`, `batch/decrypt/:key`, `batch/sign/:key` and
`batch/verify/:key`, send one top-level `format` and a `batch_input` array
containing 1–32 objects with the corresponding single-operation fields.
One key and format apply to all items. The aggregate encoded string budget
is 8 MiB in each direction. Each input field must fit a single Vault JSON
string. Results appear in order in `batch_results`. An operation error
fails the batch. An invalid detached signature yields `valid=false` for its item.

Grant `decrypt-verify` alone to applications requiring sender verification.
Direct decryption accepts unsigned messages. Inspect the `valid` field for
detached verification even on HTTP success. Classical operations carry a
warning. The `pqc_policy_enforced` field describes the selected policy, not
proof that a signature was valid.

Maximum plaintext is 4 MiB after decoding and decompression. Maximum binary
OpenPGP message is 8 MiB. Vault also applies a default
[1 MiB per JSON string limit](https://developer.hashicorp.com/vault/docs/configuration/listener/tcp).
For large requests replace a payload field with its `_parts` array, such as
`plaintext_parts` or `ciphertext_parts`. Split the already encoded text at
512 KiB boundaries. The Go SDK handles this automatically. Up to 32 ordered
pieces are joined in one request before cryptography. Responses use a single
field. This is bounded in-memory processing, with no streaming or persistent
upload state.
