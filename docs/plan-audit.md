# Implementation coverage through v0.5.0-dev

Numbers are stable references to the initial design, retained for traceability. The descriptions below summarize each requirement. The [API reference](api.md) describes the current contract. The [review](review.md) records the behavioral checks and residual risks. The tables below track implementation and evidence separately. A route match tests dispatch only. A local pass is specific to the tested version and environment.

## Design decisions and differences

| Lines | Disposition |
| --- | --- |
| 1–179 | Feasibility and provider research led to a native Go external engine. Transit alone does not implement the certificate, packet, subkey or signer-trust workflows. The original proof of concept is superseded by live and peer tests. |
| 180–244 | The server calls Go libraries directly and uses Vault logical storage. No keyserver, local GnuPG keyring, external Transit service or persistent private cache. The CLI can encrypt locally using a public certificate. |
| 245–315 | Composite v6 is the default. Conventional v4 profiles are explicit. No separate conventional-only v6 generator. RSA-4096 is the default RSA size. See [peer results](compat.md). |
| 317–369 | Generated certification primary, user IDs, separate operational subkeys and history. Types are managed, imported, public and subkeys-only. Allowed operations follow Vault ACLs, mount policy and key state. External private providers remain deferred. |
| 371–413 | All listed lifecycle actions have routes. Unprotected full private import is excluded. Updates accept complete supported signed snapshots and check continuity. The provider refuses unsupported packet loss. Passphrases stay out of persisted records. |
| 415–451 | Expiry is derived. Replaced primaries have separate history. Archive follows disablement or revocation. Pinned verification returns the policy result plus expiration and state for eligible records. There is no unrestricted mathematical verdict for revoked or disabled certificates and no recovery using revoked keys. A stored timestamp cannot prove trust at signing time. |
| 452–544 | Separate recipient, signer and decryptor lists, default signer, pending staging and a bounded recipient change log. Approval uses a full fingerprint. Approved subkey rotation follows the primary. Expiration and approval checks cannot be disabled by a ring. |
| 545–616 | Scheduled rotation is opt-in. The proposed 180d/365d/30d values are configurable. Retain old subkeys until their primary is retired or destroyed. No automatic destruction. See [lifecycle](lifecycle.md). |
| 618–656 | Single and group crypto, detached, cleartext, embedded, combined, re-encryption and batch operations. Password-only messages require explicit compatibility policy. OpenPGP armor or base64 binary. |
| 658–677 | Limits in [API](api.md) apply to binary data before transport expansion. The local streaming tool targets a single external composite recipient. No large-file session key return, streaming server decryption or hidden upload state. |
| 681–778 | All 56 method and path pairs are traced individually by [TestApprovedRouteContract](../internal/backend/contract_test.go). Additional migration and operation routes are in the [API reference](api.md). |
| 782–907 | The illustrative wire examples changed. Use profile=gnupg on an explicitly exempted permissive mount for v4 Curve25519, an empty rotate write for both usages, and profile, generation and fingerprint metadata. The [worked examples](examples.md) describe current fields. |
| 908–979 | Exact paths separate operation, trust, rotation, recovery and wrapped export. Use keyring and minimum_valid_signatures on roles. Authenticated intake always requires known eligible signers. See [ACL examples](../examples/policies). |
| 981–1043 | Small current manifest, digest-addressed private and public OpenPGP, one last certificate per historical primary, generation metadata and current primary fingerprint index. Short key IDs are search hints in rings. No global key ID authority, per-subkey snapshots or separate schedule index. |
| 1044–1063 | Manifest commits last, stale index results are filtered, and rebuild migrates and collects interrupted writes. One backend coordinates striped key locks, group reads and exclusive binding changes. There is no cluster-wide compare-and-swap. |
| 1065–1131 | Creation-time export choice, bounded protection and message processing, separate authorization, audit HMAC and response wrapping. See [review](review.md) for assurance limits, including Go memory handling and FIPS. |
| 1133–1212 | Package layout consolidated into internal/backend, internal/cert and internal/message, with two commands, a client, examples and test runners. |
| 1213–1250 | The Go SDK wraps an authenticated Vault API client. Method names follow [client guide](client.md). It propagates Vault errors and contexts, handles transport encoding and exposes explicit signature decisions. |
| 1252–1299 | Each listed peer family has results. See per-scenario table below. Race, resource limits, migration and bounded round-trip fuzz checks ran. A hostile parser assessment and independent cryptographic review remain outside these results. |
| 1301–1350 | Self-managed Enterprise 2.2.2+ent on macOS ARM64 tested. Ubuntu ARM64 and emulated AMD64 smoke tests passed. Kubernetes, Compose and Nomad examples supplied. Those deployments, Community and HCP were not qualified. |
| 1352–1467 | Phase checks below replace estimates with evidence. Phase 6 still has infrastructure and independent review requirements. |
| 1471–1515 | Initial checklist below. Protected export, periodic rotation and v6 composites are included. Third-party certification management, hardware providers, keyserver sync and returning decrypted session keys remain deferred. |

## Phase 6 validation update

The [30-minute comparison and election drills](soak-failover.md) cover repeated
rotation, throughput by generation, built-in KV controls and opt-in Go client
retries on a single host. The [three-voter test](cluster-performance.md) exercises TLS, a restricted
application token, file auditing, key growth and an active-node step-down.
The [rolling restart drill](operations.md#three-voter-upgrade-drill)
covers the version switch and all three voters. Live DR promotion and
post-promotion rotation passed. The remaining topology gaps include
licensed Performance Replication, production seal wrapping, multi-host
latency and mixed-version writers. The independent review is outstanding.

## PQC amendment

Inventory, per-key and ring PQ status, migration, message inspection, role re-encryption and crypto-policy routes are implemented. Required mode rejects legacy decryption, including recovery. To migrate, use a separately authorized compatibility mount or controlled window with explicit legacy decryption permissions, verify destination keys, convert unsigned input and test recovery before retiring sources. Signed messages require an application decision about preserving the signature. No implicit downgrade or mixed classical and composite envelope is permitted. The default covers new work only. Previously distributed conventional ciphertext does not gain post-quantum protection.

## Roadmap work packages

### Phase 0 — Cryptographic foundation

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1358 | Pin and review dependencies | go.mod, go.sum and module verification |
| 1359 | Build independent OpenPGP provider | internal/cert and internal/message |
| 1360 | Formalize interoperability profiles | Four suites in README and compatibility matrix |
| 1361 | Generate intentionally separated certification, signing, and encryption keys | Generated primary flags and subkey bindings in internal/cert |
| 1362 | Establish GnuPG integration fixtures | scripts/smoke.sh and scripts/compat |
| 1363 | Validate protected private key import and export | GnuPG full protected round trip and offline refresh |
| 1364 | Validate supported packet formats | Packet inventory and published RFC examples |

### Phase 1 — Vault plugin foundation

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1372 | Initialize Go module and repository structure | Go module and separate CLI and server commands |
| 1373 | Implement Vault plugin entry point | cmd/vault-plugin-secrets-pgp |
| 1374 | Implement backend factory | backend.Factory and strict FIPS guard |
| 1375 | Implement storage repository | storage.go and material.go |
| 1376 | Implement configuration endpoints | config and config/crypto-policy |
| 1377 | Implement schema versioning | Schema 1 reads and schema 2 rebuild and replay |
| 1378 | Create local Vault development environment | Disposable dev and non-dev Vault harnesses |
| 1379 | Establish automated build and registration | Makefile, smoke registration and packaging |

### Phase 2 — Core key management

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1387 | Key generation | Four key profiles |
| 1388 | Public and private import | Protected full, dummy primary and public imports |
| 1389 | Public export | Current and historical public export |
| 1390 | Metadata retrieval | Metadata, paged inventory and status |
| 1391 | Fingerprint indexing | Full primary index with manifest recheck |
| 1392 | Key state management | Management states plus derived expiration |
| 1393 | Exportability enforcement | Creation-time flag, independent ACL and wrapped export test |
| 1394 | Initial revocation support | Applied and detached revocation certificates |

### Phase 3 — Cryptographic operations

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1402 | Encrypt and decrypt | Single-key, ring and role workflows |
| 1403 | Detached signing and verification | Detached binary and armored output |
| 1404 | Combined signing and encryption | Signed role workflow and mandatory verification |
| 1405 | Integrity enforcement | Bounded read through message completion |
| 1406 | Binary and armored payloads | Format and transport part tests |
| 1407 | Multi-recipient encryption | Every recipient in TestCompositeFlow |
| 1408 | Payload resource limits | Effective policy ceilings and live 4 MiB round trip |
| 1409 | Vault policy integration | Restricted client, namespace and wrapping tests |

### Phase 4 — Keyrings and trust

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1417 | Named keyrings | Named ring CRUD |
| 1418 | Membership management | Replace and individual usages |
| 1419 | Fingerprint approval | Full primary pin and approval |
| 1420 | Bulk public key import and export | Bundle replay, capacity preflight and export |
| 1421 | Trusted signer enforcement | All signatures checked, distinct signer threshold |
| 1422 | Operation roles | Roles bound to ring write and private fingerprints |
| 1423 | Recipient restrictions | Fixed recipients and mixed-suite rejection |

### Phase 5 — Advanced lifecycle management

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1431 | Signing and encryption subkey rotation | Pair or individual subkeys |
| 1432 | Primary key replacement | History and required rebinding |
| 1433 | Automatic rotation | Write-safe callback and per-usage deadlines |
| 1434 | Identity management | Add, list, state and revoke by digest |
| 1435 | Expiration extension | Primary and subkey renewal, TestExpiredRecipient |
| 1436 | Revocation certificates | Detached issue and verified application |
| 1437 | Offline primary key support | GnuPG v4 protected subkeys and refresh |
| 1438 | Archival and controlled destruction | Archive, tombstone and primary retirement |
| 1439 | Recovery operations | Pinned recover and verify-history |

### Phase 6 — Production readiness

| Line | Deliverable | Implementation or qualification |
| --- | --- | --- |
| 1447 | HA and replication testing | Partial. Raft failover, DR synchronization and promotion passed. Performance replication remains unavailable. |
| 1448 | Concurrency and performance testing | Race suite, multi-node TLS load, 2,000-key inventory and sustained mixed traffic |
| 1449 | Audit validation | Default file HMAC and wrapping ACL, other devices untested |
| 1450 | Backup and restore testing | Same-cluster snapshot rollback and protected reimport |
| 1451 | Compatibility matrix expansion | See compatibility matrix and GnuPG limitations |
| 1452 | Client SDK | pkg/client and streaming CLI |
| 1453 | Operational documentation | Operations, migration, capacity and test guides |
| 1454 | Release automation | Archives, two levels of checksums and CI definition. No external publication. |
| 1455 | Independent review preparation | Review record and reproduction instructions. Independent assessment outstanding. |

## Scenario checks

| Line | Scenario | Evidence |
| --- | --- | --- |
| 1275 | Vault generates key → GPG imports | Live smoke, classic and RSA-4096 |
| 1276 | GPG exports public key → Vault imports | Live smoke, peer public export |
| 1277 | GPG exports protected private key → Vault imports | Live smoke, protected full key and secret subkeys |
| 1278 | Vault encrypts → GPG decrypts | Live smoke, byte comparison |
| 1279 | GPG encrypts → Vault decrypts | Live smoke, classic and RSA-4096 |
| 1280 | Vault signs → GPG verifies | Live smoke, machine-readable VALIDSIG on classic |
| 1281 | GPG signs → Vault verifies | Live smoke, external detached signature |
| 1282 | Multi-recipient encryption | TestCompositeFlow, both recipients |
| 1283 | Rotate encryption subkey | TestCompositeFlow and live reload |
| 1284 | Rotate signing subkey | TestCompositeFlow and TestRetirePrimary |
| 1285 | Revoke primary key | TestMigrationAndRevocation |
| 1286 | Expired recipient | TestExpiredRecipient, both direct and ring, followed by signed extension |
| 1287 | Modified ciphertext | TestCompositeFlow, changed final byte |
| 1288 | Invalid required signature | TestCompositeFlow and message package verification tests |
| 1289 | Unknown signing key | TestRingStagingAndSignatureThreshold and message tests |
| 1290 | Vault restart | Raft restart and surviving signed role |
| 1291 | Vault HA failover | Three voters, leader loss, successful subsequent rotation |
| 1292 | Backup and restore | Raft snapshot and protected export restore |
| 1293 | Restricted Vault token | HTTP 403 on decrypt and on unwrapped export |

## Initial release checklist

| Line | Scope | Evidence |
| --- | --- | --- |
| 1475 | Native external Vault secrets engine | Live Enterprise mount |
| 1476 | No runtime GnuPG dependency | Go binary with no subprocess provider |
| 1477 | OpenPGP v4 interoperability profile | gnupg and legacy-rsa |
| 1478 | Ed25519 and Curve25519 generation | gnupg v4 only |
| 1479 | RSA-3072 and RSA-4096 compatibility | 3072 in the matrix, 4096 in the live smoke |
| 1480 | Public and private key import | Protected private keys only |
| 1481 | Public key export | Generation selection |
| 1482 | Non-exportable managed private keys | Opt-in required when created or imported |
| 1483 | Named keyrings | Ring CRUD |
| 1484 | Fingerprint-based trust | Full primary pins |
| 1485 | Single and multiple recipient encryption | Single and 32-recipient runs |
| 1486 | Decryption | Both composite suites and classical compatibility |
| 1487 | Detached signing and verification | RFC and peer tests |
| 1488 | Signed encryption and authenticated decryption | Signature-gated role intake |
| 1489 | Manual subkey rotation | Add or rotate |
| 1490 | Basic revocation | Primary, user ID and subkey |
| 1491 | Vault ACL examples | examples/policies |
| 1492 | Automated GnuPG interoperability tests | scripts/smoke.sh and scripts/compat |
| 1493 | Local development environment and documentation | README and docs/operations.md |
