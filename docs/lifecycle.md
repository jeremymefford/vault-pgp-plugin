# Identity and subkey lifecycle

Use paths relative to the plugin mount. Read `keys/:name` before modifying a certificate and send the returned integer `revision` on the write. A stale revision fails without saving changes. After any certificate change, export the updated public certificate and distribute it to relying parties.

## Manage a single identity

Read `keys/:name/identities`. The `identities` list includes revoked user IDs. The `ids` map associates each uppercase SHA-256 digest with its exact OpenPGP user ID string. The digest covers the original bytes, including spaces, punctuation and email address. The `states` map uses the same IDs and reports the self-certification state as `valid`, `revoked`, `expired`, `future` or `invalid`. Check the primary key's state and expiry separately.

Write `keys/:name/identities/:id/revoke` with the ID from the map. The original `keys/:name/identities/revoke` route still accepts the exact `identity` string. A v4 certificate needs at least one remaining valid identity. Revocation preserves the signed record.

## Manage a single subkey

Read `keys/:name/subkeys` for full fingerprints, usage, selection, revocation and expiration. Times are Unix seconds. An `expires` value of zero means no independent deadline on that binding. Primary expiration and revocation still apply.

| Write path | Request and effect |
| --- | --- |
| `keys/:name/subkeys` | Set `usage` to `sign` or `encrypt`. An optional `expiration` overrides the configured subkey lifetime. |
| `keys/:name/subkeys/:fingerprint/expire` | Supply `expiration` as a duration from **subkey creation**. Zero clears the subkey lifetime. A positive duration must end in the future. |
| `keys/:name/subkeys/:fingerprint/revoke` | Optionally supply a `reason` up to 256 bytes long. The primary and other subkeys retain their own state. |

Expiration writes issue a new binding signature. Renewing an older subkey can make it the selected key for that usage. Check `selected` before distributing the result. OpenPGP timestamps have one-second precision. A peer enforcing monotonic updates may reject a changed signature issued in the same second as its predecessor.

The separate `keys/:name/expire` operation sets the primary expiration and the newest non-revoked signing and encryption subkeys to the same absolute expiration. To retain shorter independent lifetimes, set them again afterward.

## Schedule automatic rotation

Set these fields on creation or update them at `keys/:name/config` for an active key with a private primary. Configuration writes preserve unspecified settings. Durations accept seconds or Vault duration strings, up to ten years.

| Field | Behavior |
| --- | --- |
| `rotation_period` | Maximum age of an enabled subkey, at least one day when nonzero. Zero disables scheduling unless the same request explicitly enables lifetime-based rotation. |
| `rotation_enabled` | Explicitly pause or resume. Without an explicit switch a positive period enables scheduling. |
| `subkey_lifetime` | Lifetime for newly created subkeys. Zero uses primary lifetime for the initial pair and no independent lifetime for subsequent rotations. Configuration changes alone do not rewrite existing signatures. |
| `renew_before` | Lead time before subkey expiry. A positive value requires a longer `subkey_lifetime`. The default is zero. |
| `rotate_signing_subkeys` | Include signing subkeys in automatic rotation. Defaults to true. |
| `rotate_encryption_subkeys` | Include encryption subkeys in automatic rotation. Defaults to true. |

An enabled schedule needs at least one usage and a positive period or lifetime. For example, the following creates a key whose encryption subkey rotates after 75 days. Its signing subkey also expires after 90 days and needs manual renewal.

```sh
vault write pgp/keys/archive-service \
  subkey_lifetime=90d renew_before=15d rotation_enabled=true \
  rotate_signing_subkeys=false rotate_encryption_subkeys=true
```

Vault evaluates each enabled usage independently. The deadline is the earlier of the period and the renewal deadline. Renewal uses the earlier of the signed expiry and the configured lifetime measured from subkey creation, minus the lead time. Missing subkeys are due immediately. The earliest eligible deadline appears in `next_rotation`. Zero means no rotation is scheduled. The plugin suppresses deadlines at or beyond primary expiration.

The periodic callback runs on a write-safe Vault node. It replaces due subkeys and keeps their predecessors for historical use. If both usages are due, one generation records the pair. After downtime, the next pass handles overdue usages. A failed rotation leaves the last committed generation in place for retry. Choose a renewal window longer than expected downtime and callback delays. Monitor storage capacity as prior subkeys accumulate.

Disabling a key pauses its schedule. Re-enabling recomputes deadlines from the certificate. Manual `keys/:name/rotate` still replaces both usages regardless of the automatic switches. The primary fingerprint stays the same through subkey rotations.

## Recovery-only scheduling

The profile denylist overrides ordinary rotation. The periodic job leaves
the current generation untouched and skips restricted keys. Use
`rotation_enabled=false` to pause an old schedule explicitly. A removal
from the list may otherwise trigger a past-due rotation. An administrator
can migrate to an allowed composite primary. Export a permitted recovery
copy before replacement if required. Private export addresses the current
primary only.
