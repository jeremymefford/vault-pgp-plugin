# Operating the OpenPGP mount

## Separate duties

Review the [default recovery-only list](api.md#recovery-only-profiles) before upgrading. Place partner integrations that need GnuPG v4 on a different mount from
composite-only applications. Start with the exact paths in
[examples/policies](../examples/policies). A grant on a keyring or role
lets a caller use every bound identity for that operation. A grant to change
the bindings controls which private identities that operation can use.
Treat the latter as administrative access.

Keep `config`, key creation, import, approval, binding administration,
revocation, historical recovery, private export and destruction out of
ordinary application policies. A writer to a single-key import path can
activate an identity by supplying its fingerprint. For two-person staging,
allow the importer only `import/keyring` and grant approval and binding to
a different operator. Avoid wildcard grants on `export/*` and `keys/*`.
Keep `log_raw` disabled on audit devices. Test the actual audit devices
and any HTTP logging intermediaries with synthetic values.

## Rotation and retirement

1. Record the expected primary fingerprint independently. Read
   `keys/:name/pqc-status` and `keys/:name/subkeys`. Monitor
   `near_storage_limit`, `rotation_overdue`, expiry and selected usage.
2. To schedule a replacement signing and encryption pair, write
   `rotation_period=90d` and the current `revision` to
   `keys/:name/config`. The backend's periodic callback handles due keys
   on eligible active nodes. The time is a due date, with no exact timing
   guarantee. A manual add preserves an earlier period-only deadline. See [scheduling](lifecycle.md) for independent lifetimes.
3. Redistribute the public certificate after any change. Recipients
   independently validate the primary fingerprint. Disable the whole record
   to prevent fallback to an older eligible subkey. Local state changes do
   not invalidate copies already distributed.
4. Before changing the primary, record the generation and fingerprint.
   Primary replacement requires new identity and expiry parameters if
   those values should be retained. Rebind keyrings followed by roles.
   Confirm new encryption, signatures and access to required older data.
5. A generation selects a primary. All subkey generations sharing that
   primary use its last stored certificate. `recover/:key` requires a
   matching fingerprint and decrypts with permitted historical material.
   `verify-history/:key` checks against the stored certificate. Confirm
   current revocation information independently before trusting old messages.
6. Only after retention and recovery requirements have been met, use
   `keys/:name/retire-primary` with an old generation, the old fingerprint
   and current revision. The operation removes the old primary and all
   associated secret subkeys together. The public certificate stays available.
   The separate `destroy` operation on an archived record also deletes
   historical records. Neither operation purges backups, snapshots or
   previously exported copies.

## Offline GnuPG primary

The GnuPG owner keeps the primary private key offline and exports a complete
protected set with `gpg --armor --export-secret-subkeys`. Protect the
transfer and passphrase independently. Import with `import/subkeys/:name`.
The primary is a GnuPG dummy packet. The plugin checks every real subkey
for passphrase protection. Use a v4 Ed25519 and cv25519 or supported RSA
certificate and a compatibility mount for these operations.

The owner creates new subkeys offline and resends a full protected export.
Use `import/refresh-subkeys/:name` with the old fingerprint and current
revision. Updates retain prior revocations, reject missing subkeys and leave
local trust unchanged unless the primary is revoked. Test messages addressed
to both old and new subkeys. Use the signed public update endpoint for
public-only copies.

## Backup and recovery

Vault storage is the primary recovery mechanism. Protect the Vault barrier,
seal, storage snapshots and associated recovery procedures. Test restoration
with the exact plugin and catalog checksum on each node. After rollback,
reconcile key state, revocations, policy and ACLs before restoring client
access. Material created after a snapshot may be absent from that snapshot.

For deliberately portable identities only, set `exportable=true` when
creating or importing a full key. Grant the exact private export route
separately. The caller must provide the current fingerprint and a strong
random passphrase. Use a protected request body over TLS. Never place the
passphrase in shell arguments, command history or logs. Store the protected
export separately from its passphrase. Re-import on an isolated mount,
check the fingerprint and decrypt known test data before relying on the
copy. An export contains a certificate and its keys. It omits ACLs, previous
primaries, roles, trust decisions, schedules and other mount configuration.

## Reproduce the Enterprise drill

Use an isolated test machine with a Vault Enterprise executable and its
license file. The script allocates temporary data directories and loopback
ports, runs its own servers, and ignores the user's Vault client address and
token. The local test uses plaintext HTTP, one unseal share and disposable
data. Production deployments need their own TLS, seal and access controls.

```sh
make build
VAULT_BIN=/opt/vault/bin/vault VAULT_LICENSE_PATH=/etc/vault.d/license.hclic \
  python3 -I scripts/raft_test.py
```

The drill tests a one-node restart, a same-cluster snapshot rollback, a
three-voter election, decryption and rotation after leader loss, standby
forwarding, and full cluster restart with signed role verification. It
does not simulate Enterprise performance replication, DR promotion, a
different seal, a network partition or an upgrade. Add the independent
[Rust exchange](../scripts/interop/README.md) to verify both composite suites.

## Upgrade an existing mount

1. Quiesce writers and scheduled rotations. Capture a tested snapshot, old plugin executable and checksum, mount policy, roles and representative historical ciphertext. Keep plaintext test values synthetic. Check disk space for temporary duplicates during migration.
2. Install the new executable under a distinct filename on every node. Register that command and its checksum under the existing plugin name with version `v0.5.0-dev`. Tune the mount's `plugin_version` and use the [versioned plugin reload](https://developer.hashicorp.com/vault/api-docs/system/plugins-reload). See [the tested flow](../scripts/upgrade.py) and [Vault upgrade guidance](https://developer.hashicorp.com/vault/docs/upgrading/plugins). An unversioned catalog change alone did not switch the running test mount.
3. Check health for schema 2. Test old and current decryption and a signed role before migration. New writes can already create schema 2 records. Never point an older reader at upgraded data.
4. Write `maintenance/rebuild` with `limit=10` initially. Send each nonempty `next` as the following request's `after`. This administrative operation takes an exclusive mount lock per page. It migrates inline records, repopulates the fingerprint index, converts referenced history and removes unreferenced blobs. Repeat from the beginning to verify zero additional migrations. Unknown failures require investigation before continuing. No transaction spans the entire mount.
5. Verify current fingerprints, generations, schedules, pinned recovery and application roles. Re-enable traffic and observe overdue keys. A rollback requires the matching pre-upgrade snapshot and previous binary. Reconcile writes since the snapshot before any rollback.

With absolute `VAULT_BIN` and `VAULT_LICENSE_PATH` exported, set `VAULT_PGP_BASELINE` to the v0.2.0-dev executable and run `make upgrade` to repeat the isolated drill. The local macOS test fixtures are kept under `bin/fixtures` outside release archives. A v0.3.0-dev or v0.4.0-dev baseline additionally checks an existing permissive mount with previously generated conventional ciphertext. The upgrade drill uses one node. It does not validate rolling mixed-version operation.

## Replication and capacity

Run `python3 -I -B scripts/replication.py` with the same two Enterprise environment variables to create separate disposable pairs for performance and DR replication. The script attempts both and returns failure if either is unavailable. It never connects to a supplied cluster address. Use `make dr` to run DR alone. The DR harness confirms log streaming after rotation, stops the original primary, promotes the secondary without forcing promotion and validates old and fresh ciphertext after another rotation. The disposable test uses a single share. It exercises the [official DR promotion API](https://developer.hashicorp.com/vault/api-docs/system/replication/replication-dr). Rehearse the production quorum, routing and failback separately.

Follow [capacity measurements](performance.md) and review the private and public sizes reported by `keys/:name/pqc-status`. For protected export, an additional work budget applies independently of storage. Count the primary and every subkey, including expired and revoked packets. The v6 budget allows 16 secret packets, so plan primary replacement before an eighth full pair. For the v4 export settings the budget allows 49 secret packets. Certificate size and other checks can bind earlier. Confirm each portable backup by reimporting it. The 80 percent storage warning alone cannot identify the export work limit.

## Three-voter upgrade drill

With the same two environment paths and `VAULT_PGP_BASELINE` set to
a prior v0.3.0-dev or v0.4.0-dev binary, run `python3 -I -B scripts/ha_upgrade.py`.
This creates three fresh TLS-enabled Raft voters, mounts the old plugin
in permissive mode, generates conventional ciphertext and a composite
signed message, then stages a versioned v0.5 binary under a new filename.
It tunes the mount, reloads the plugin, and checks all three ingress
paths. It restarts each standby and then the original active node. After
each restart it checks Raft convergence, the recovery-only policy, old
decryption and role verification. It rotates again after the election.

The harness uses a common plugin directory, one host, a temporary test
certificate, one unseal share and a locally generated test token. Production
rollouts need verified binaries on every host before registration. Avoid
running different versions as concurrent writers. A rollback to an older
plugin could remove recovery-only protections. Reconcile policy, ACLs and
the matching data snapshot before restoring access.

## Responding to leader changes

During election the HTTP client can see a redirect or a server error.
Use the production ingress's active-node checks and monitor failures by
status and operation. Respect application deadlines. Reconcile the
current revision and fingerprint after an ambiguous management write
before submitting any new mutation. A retried rotation can create an
extra generation. The cluster test deliberately records raw HTTP results
without retrying or following redirects.


Probe every ingress independently. Direct health on a newly elected leader
can succeed while other voters are still redirecting. For active-only
routing, use the [default health codes](https://developer.hashicorp.com/vault/api-docs/system/health)
without overriding standby status and admit HTTP 200. Test actual forwarding
on every path that carries application traffic. Alert separately on rejected
attempts, successful retries, exhaustion and caller latency. See the
[measured elections](soak-failover.md) and the [Go retry policy](client.md#go-client-failover-handling).
