# Implementation review and validation

Development snapshot v0.4.0-dev with a [v0.5 follow-up](#v05-follow-up-review), 2026-12-17. This is an implementation review by the
authoring team. Independent cryptographic review and deployment-specific
compliance assessment are outstanding.

## Checks performed

| Area | Evidence and outcome |
| --- | --- |
| Certificate provider | Exercised both composite suites, Curve25519 and RSA. Checked certification-only generated primaries, independently bound subkeys, same-second rotation, signed renewal, permanent revocations and stale certificate updates. Imports compare packet inventories to detect silent drops. Full secret imports require every secret packet to be protected. The subkeys-only path accepts a GnuPG v4 dummy primary and protected real subkeys. |
| OpenPGP messages | Verified the independent [RFC 9980 examples A.3 and A.4](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.3) including signed decryption and the A.3 detached signature. Checked bounded output, altered ciphertext, missing signers, extra untrusted signatures, revoked decryption subkeys and mixed recipient rejection. |
| Vault authorization | Exercised an encrypt-only token and confirmed HTTP 403 on decryption. Application routes reject key overrides. An identically named key in another Enterprise namespace could not decrypt across namespaces. Checked HMAC protection of plaintext, export passphrase and protected private output on a default file audit device. |
| Keyrings and roles | Changing an approved primary, replacing a ring, or deleting and recreating the same ring invalidates role bindings. Tests cover disabled members, duplicate recipients, public-only decryption attempts and stale revisions. |
| State and concurrency | Injected a failed active-record write. Tested one winning writer with the same expected revision, idempotent scheduled rotation and historical decryption across a real plugin reload. Ran the Go race detector. |
| Client and transport | The client requires explicit verification and a named signer before returning authenticated plaintext. The live 4 MiB round trip exposed a listener string limit. Bounded transport parts passed with the default listener. |
| GnuPG compatibility | GnuPG 2.4.8 and 2.5.25 on macOS ARM64 exchanged v4 public certificates, ciphertext and detached signatures in both directions. The compatibility profile emits the legacy armor checksum to satisfy this implementation. Both versions also imported a protected v4 key, exported only its secret subkeys, verified standalone signatures and rotated the offline subkey set. A separate test covers GnuPG OCB input. |
| Independent composite exchange | The two-way [rPGP 0.22.1 test](../scripts/interop/README.md) passed for both composite profiles through the Go packages and through the live Vault HTTP API. Fresh keys on each side, public key validation, detached signatures and ciphertext in both directions. |
| Enterprise integrated storage | The non-dev [Raft test](../scripts/raft_test.py) verified a restart, snapshot rollback from generation 2 to 1, three voting nodes, leader loss, another rotation, old and new decryption, rejoin, standby forwarding and full-cluster restart with a signed role. One combined run timed out. The repeat passed with a 60-second HTTP timeout. |
| Portability and trust | Round-tripped an opt-in protected composite export. Checked non-exportable and disabled records, selection of a single new subkey, retention of the high profile, and historical public verification after retiring old secrets. Keyring staging tests cover conflicts, retries, partial storage failure and revocations. |
| Client operations | Real server tests covered multi-item encrypt and decrypt, embedded and cleartext signing, verification against pinned keyrings, local file encryption and protected restore. Unit tests cover rejection of altered messages, failed batches and ineligible recipients. |
| Builds | Go 1.26.6, Vault SDK v0.26.0, go-crypto v1.5.2. The live server was [Vault Enterprise 2.2.2+ent](https://releases.hashicorp.com/vault/2.2.2+ent/) on macOS ARM64. Linux cross-builds passed an offline Ubuntu smoke test on ARM64 and emulated AMD64. |

## Reproduce

```sh
make checksums test race vet fips-check
GOFIPS140=certified go test -count=1 ./internal/...
VAULT_PGP_TEST_GPG=1 VPGP_GPG_TEST=1 go test -count=1 ./internal/cert ./internal/message
make interop
curl -fsSL https://www.rfc-editor.org/rfc/rfc9980.txt -o /tmp/rfc9980.txt
RFC9980_TEXT=/tmp/rfc9980.txt go test -count=1 -v ./internal/message -run TestRFC9980
```

The optional encrypted examples use only published test vectors and check the
text edition's SHA-256 digest. The offline detached-signature test uses
the public certificate and signature in `internal/message/testdata/`.
Follow [the Enterprise smoke instructions](examples.md#vault-enterprise)
for integration. Add `--gpg` for the disposable classical exchange. The
[operations guide](operations.md) includes the non-dev Raft test. The
[optional Rust exchange](../scripts/interop/README.md) also runs on that cluster.

The standard Go suite measured 79.1% statement coverage.
This measures execution of Go statements only. It excludes live API and
cross-process checks and says nothing about requirements completeness.

## Work package reviews

I checked the implementation against the [approved work packages](plan-audit.md), including refusal behavior and preservation of committed data. This was a first-party engineering review. The findings below identify the decision, the regression evidence and where the measured guarantee ends.

| Work package | What I checked and changed | Remaining qualification |
| --- | --- | --- |
| 0. Provider and interoperability | Checked generated key flags, supported packet preservation, private protection, and published vectors. Insisted on machine-readable GnuPG import and signature results after the experimental composite import failed. Tested v4 RSA-4096 public import, inbound encryption and outbound signing through Vault in addition to the [peer matrix](compat.md). | Each peer result is specific to version, suite and direction. A classical signing primary with a composite encryption subkey does not meet the default authentication policy. |
| 1. Storage and coordination | A single inline record tied public reads and rotation capacity to private material. I separated blobs and switched the manifest last. TestManifestUpgradeRecovery verifies public reads with private storage unavailable, a failed commit, repeat cleanup, stale index suppression and old ciphertext access. The [upgrade drill](../scripts/upgrade.py) checks the old and new readers' data through a real versioned reload and migration. | Secondary indexes may contain stale hints. They cannot authorize an operation. Old schema records have inline secrets until migration. Concurrent writers across different plugin processes are outside the lock guarantee. |
| 2. Key management and custody | A growing exportable certificate could outgrow its importer’s derivation work budget before reaching the storage warning. I added budget checks on import and growth. TestPortableRotationLimit preserves generation seven, verifies protected export and then replaces the primary. The live wrapping-only ACL refused a bare request with HTTP 403 and returned a one-time wrapped response with a permitted TTL. Imported keys survived a reload. | Budget checks cover aggregate key derivation work. Also test certificate size, supported packet counts, mount limits and backup reimport. Exporting is a separate choice for each primary. No guarantee of immediate heap erasure or storage media sanitization. |
| 3. Payloads and migration | TestCompositeFlow verifies both recipients and historical signatures after rotation. TestPolicyEnforcementAcrossRoutes checks limits and compatibility controls, including batch and cleartext routes. I reviewed the password-only route separately. It checks the envelope before derivation, uses a separate concurrency bound and requires explicit opt-in. The authenticated role enforces verification before returning plaintext. | A direct decryption grant permits unsigned input. Password recipients have no signer identity. A bounded armor round-trip fuzz exercise is limited to serialization. |
| 4. Keyrings and trust | I separated pending imports from authorized members. An overfull staging list now fails before the first record write. TestStagingCapacityBeforeCommit, TestStageBundle and TestRingStagingAndSignatureThreshold cover preflight, interrupted writes, retry, default signer pinning and distinct signers. TestGroupPins covers replacement and deletion followed by recreation. | No transaction spans a bundle. Retry identical interrupted imports before approving them. The 32-entry change window supplements the Vault audit trail. Changes to authorized bindings require a role rewrite. |
| 5. Lifecycle and history | I checked independent deadlines, stale revisions and manual versus periodic rotation. TestExpiredRecipient advances the clock through expiry, checks direct and ring refusal and then verifies renewed access. TestRetirePrimary checks public historical verification after removing secrets. Live GnuPG tests refresh offline subkeys and refuse an older set. | A generation points to the last certificate for its primary. This cannot reconstruct every historical trust decision. No recovery through a revoked primary. Revocations and public updates must still reach outside parties. |
| 6. Enterprise deployment and scale | Real Raft restart, rollback, leader change, standby forwarding, namespace separation, HMAC checks and [workloads](cluster-performance.md) ran. DR streaming caught up through rotation. After stopping the old primary we verified promotion, both old generations, and a new rotation. The performance replication enable call returned HTTP 401 with feature disabled. I reviewed local package checksums and the release inputs. | Performance secondary behavior, deployment-specific seals, mixed-version writers, native AMD64 operation and independent review remain unverified. The benchmark used ordinary integrated storage, distinct from Enterprise Performance Replication. |
| SDK and local file command | Checked context-aware calls, explicit verification results, bounded transport fragments, fingerprint pinning, rechecking revision before publication, and failure when a destination exists. The live smoke decrypts a locally produced test file. | A file over 4 MiB needs a recipient that can decrypt externally. Local publication depends on filesystem support and cannot guarantee a distributed atomic read of policy and file publication. |

## Review decisions

- Version 2 writes public and secret OpenPGP blobs under per-name digest paths. Vault protects storage through the barrier. Private blobs and legacy inline key and history paths are marked for seal wrapping where supported. Confirm the actual seal and configuration independently. No import passphrase is retained in a record.
- The manifest selects committed material. A primary replacement first saves the previous primary. A failed write can leave unused storage. Rebuild walks current and historical references before cleanup. Destruction, retirement and cleanup do not remove copies from prior backups or replicas.
- Per mount, up to eight requests enter backend processing. At most two passphrase operations enter concurrently. Single-key work uses one of 64 lock stripes. Group reads acquire all stripes in fixed order. Binding, maintenance and policy writes are exclusive. The per-mount pool reuses only public parsed objects within a clock second. Every use rechecks the committed manifest and blob. Private keys stay request-local. Forwarding flags direct operations to the authoritative node for nonlocal mounts. Long scans and periodic rotation still cost work proportional to the number of keys.
- The default policy enforces composite algorithms even for historical
  recovery. Migration modes permit deliberate classical operations. Perform
  legacy re-encryption before replacing or retiring the source key, then
  restore required mode. Signed input is rejected by re-encryption to avoid
  stripping the signature. Plain decryption never claims signer trust.
- Revocation data arrives through operator updates. No automatic keyserver
  synchronization occurs. Retained subkeys stay in the certificate and the
  library selects an eligible key. Explicitly disable a key when no older
  operational subkey should be eligible. Rotate the primary before either
  binary certificate approaches 256 KiB or the export work limit binds. Monitor rotation warnings and refresh downstream copies.

## FIPS boundary

[HashiCorp's FIPS 140-3 guidance](https://developer.hashicorp.com/vault/docs/enterprise/fips/fips1403)
explains the separate boundary for external plugins. This build uses a
third-party OpenPGP implementation and composite constructions. Vault
Enterprise's validation does not extend to this executable.

The test suite passes with `GODEBUG=fips140=on`. The internal package
tests also passed under `GOFIPS140=certified` with the Go 1.26.6 bundled
module v1.0.0-c2097c7c. The normal artifacts use the standard toolchain
default. This check only tests module compatibility. A separate diagnostic in
`fips140=only` encountered a SHA-1 call during construction of an ML-KEM
subkey before the library upgrades the packet to v6. The backend now refuses
to mount under strict enforcement. The strict-mode test verifies that guard.
No enforcement bypass is installed. The [Go FIPS documentation](https://go.dev/doc/security/fips140)
distinguishes mode selection and approved-only enforcement.

Retain a separate provider boundary for a future validated implementation.
Assess composite key creation, cipher negotiation, protocol-required hashes,
randomness, algorithm certificates and deployment platform with the relevant
compliance authority. Neither a passing runtime test nor selecting a FIPS
Vault binary constitutes validation.

## Interoperability limits and remaining work

On a temporary GnuPG 2.5.25 build with libgcrypt 1.12.5,
`gpg --allow-9980 --import` rejected the RFC 9980 Appendix A.3 certificate
because it could not check the algorithm 30 self-signature. The fixture is
[available locally](../internal/message/testdata/rfc9980-a3-public.asc).
The experimental GnuPG key we generated used a classical Ed25519 primary
with a composite ML-KEM-768 subkey. The default plugin policy requires
composite authentication as well as composite encryption. The GnuPG
[release announcement](https://lists.gnupg.org/pipermail/gnupg-announce/2026q4/000518.html)
also flags experimental support. A successful process exit alone does not
establish that a key was imported.

The API supports the four documented key profiles and direct, operator-pinned
trust. Third-party trust certifications, unattended keyserver synchronization,
hardware-backed private keys and server-side streaming are outside this
build. Large local encryption is for external recipients. The plugin cannot
decrypt a payload above its 4 MiB limit. One ring can have more than 32
unique members across uses. Stage large exports in smaller public batches.

See the [plan audit](plan-audit.md) for deployment and external review gaps. The local archives are development artifacts. No external release, signature, independent assessment or certification was performed.

## v0.4 change review

- The profile list is a restriction on top of existing mode, key-state
  and ACL checks. The handler rechecks actual resolved profiles, including
  every outbound recipient. Direct, batch, signed, embedded, cleartext
  and historical verification paths are covered. Re-encryption checks
  source and destination separately. The old source can be used only
  where decryption remains permitted. The live test explicitly clears
  the list for compatibility fixtures, reinstates it and reloads the mount.
- Public pool entries are scoped to a mount and SHA-256 content digest.
  A request takes exclusive ownership because the provider updates
  signature-check state. Only successful payload operations can return
  an entry, within a single clock second. In v0.4 the pool held at most 128 parsed
  public objects, each from at most 64 KiB of serialized certificate. Heap usage also includes decoded objects.
  Policy, identity, digest and trust are read and checked again.
  Lifecycle mutations and private material stay outside the pool.
- The page read test exercises concurrent reads, stable ordering and
  disabled-member refusal. Worker failures discard the page.
  TestStageFailure injects a failed write to each independent staging
  path. TestManifestUpgradeRecovery covers failure at manifest commit.
  The concurrent writers must all return before the lock can release.
  A failed write can leave unused bytes or an index hint. Rebuild collects
  unused material and lookup filters against the committed manifest.
- The [load test report](cluster-performance.md) separates raw election
  errors from steady traffic. No test claims that a successful Raft
  election makes every in-flight request succeed.

## v0.5 follow-up review

I reviewed the new pool accounting, HTTP retry boundaries, load harness
and versioned upgrade separately. See the [measurements and caveats](soak-failover.md).

* **Public objects.** Checking the digest and length in storage before
  checkout ties the charged size to the actual object. A per-mount
  lock covers checkout, return, counts and clock rollover. The prior
  per-item 64 KiB cap became an aggregate 8 MiB input budget. Tests
  exercised a real generation-five certificate, a damaged backing blob,
  clock rollover, exclusive removal, aggregate capacity, the private-key
  exclusions and concurrent inventory. Heap can exceed the input budget.
* **Retry scope.** I checked both the Vault API redirect implementation
  and the underlying HTTP client's redirect behavior. Both are disabled
  for the dedicated configuration. Tests include a different destination,
  preservation of namespace and request bytes, rejected management and
  private routes, wrapping, cancellation, 403, oversized or unexpected
  errors, sealed 503 and final redirect exhaustion. The client accepts only
  two specific leadership errors and 307 on eligible HTTPS routes. It does
  not infer that transport errors are safe to replay. Test again on any
  Vault API dependency upgrade, particularly 3xx exhaustion behavior.
* **Measurements.** I retained the failed baseline final check and the
  early unclassified 503 run. Revised tests observe every ingress and
  separate HTTP attempts from caller-visible outcomes. The first
  readiness probe alone was insufficient. The raw control uses a separate
  built-in KV mount. Only fixed diagnostic labels and aggregates survive
  teardown. Synthetic traffic never targets a supplied application cluster.
* **Deployment.** The versioned v0.4 to v0.5 three-voter upgrade passed,
  including all three restarts and a post-election rotation. The harness
  temporarily permits a conventional fixture on the disposable old mount
  and restores both restrictions before the upgrade. No storage migration
  or policy relaxation is needed to use the new pool.
