# Enterprise soak and failover review

Measured December 17, 2026 on one 10-core Apple Silicon host. Each trial
used a fresh cluster of three Vault Enterprise 2.2.2+ent Raft voters,
separate storage, verified TLS, a file audit device and a disposable
application token. All listeners received traffic. The voters and driver
shared a host. These are local comparisons, with no production capacity
or uptime guarantee.

## Thirty minutes per binary

[Baseline raw data](results/ha-soak-v04.json) and [updated raw data](results/ha-soak-v05.json)
record binary digests, timings, admin results, per-operation histograms
summarized as percentiles, ingress totals and five-second resource samples.
The baseline timed phase and all 600 scheduled operations completed.
A missing Python import prevented the final applied-index wait. The
original report retains its failed status and NameError. I corrected the
import before the v0.5 run. That run passed final inventory, original
message recovery, signature and fresh round-trip checks through all
listeners and the applied-index check against a common committed index.

| Measured result | v0.4 baseline | v0.5 |
| --- | ---: | ---: |
| Timed seconds | 1,800.075 | 1,800.027 |
| Successful foreground requests | 1,642,693 | 2,090,092 |
| Foreground failures | 0 | 0 |
| Mean successful calls/s | 912.57 | 1,161.14 |
| Median / p95 / p99 ms | 19.6 / 66.1 / 98.5 | 18.8 / 36.2 / 51.8 |
| Maximum ms | 530.6 | 467.2 |
| Eight-recipient encryption p95 ms | 96.0 | 45.0 |
| Signed decryption p95 ms | 73.4 | 38.1 |
| Rotation p95 ms | 394.6 | 379.1 |
| Full inventory p95 ms | 388.6 | 429.1 |
| Peak sampled plugin RSS MiB | 176.4 | 192.2 |
| Audit file at end of traffic GB | 5.82 | 7.32 |

The [driver](../scripts/soak.py) used 2,000 hybrid keys and 24 closed-loop
clients with 1 KiB payloads. Each client cycled through the same eight
[operations](cluster-performance.md#workload) without redirects or retries.
Seven paths focus on one primary key or its role. The ring includes that
key and seven more. Original ciphertext and signatures predate rotations.
Timed checks compare plaintext and signer, require expected fields on
generated outputs and check active state and pin on metadata reads.
Full round trips run before and after traffic. One administrator changed
the schedule 360 times, scanned the inventory 180 times and rotated the
eight hot keys in turn 60 times. Provisioning and teardown are excluded.
Latency percentiles round up to 0.1 ms. Samples count starts by minute.

No concurrent builds, other benchmarks, election drills or test suites ran
during either soak. Normal desktop services remained running. The median
aggregate CPU sample for other processes was 89.9% then 68.0% where 100%
means one logical CPU. Workload medians were 737% and 733%. These are
samples from ps, subject to process grouping and sampling error. This host
was neither dedicated nor CPU-isolated. Only one long run per binary was
taken. Order effects and background variation could affect the comparison.

| Elapsed minutes | v0.4 calls/s | v0.5 calls/s |
| --- | ---: | ---: |
| 0–4 | 1,593.0 | 1,665.5 |
| 4–8 | 1,397.1 | 1,458.4 |
| 8–12 | 1,263.2 | 1,280.8 |
| 12–16 | 853.9 | 1,133.8 |
| 16–20 | 593.0 | 1,017.0 |
| 20–24 | 508.0 | 918.3 |
| 24–28 | 432.0 | 844.8 |
| 28–30 | 408.7 | 780.4 |

The increase was 27.2% overall and 91% in the last two minutes. Larger
key histories still cost more. Plan for the slowest generation and monitor
audit storage. Inventory p95 increased 10.4% under the higher achieved
load. RSS continued rising as keys grew. These runs do not distinguish
retained heap from growth due to rotations or establish a long-term plateau.

## Certificate growth

The previous pool excluded certificates over 65,536 bytes. Rotation first
crossed that threshold at minute 12 plus 25 seconds. By minute 16 every
ring member was above it. The new pool admits valid public certificates
up to the normal 256 KiB limit, while retaining at most 128 idle entries
representing at most 8 MiB serialized per mount. Parsed heap and in-flight
objects add memory beyond this budget. Each borrower owns its parsed
object exclusively. Only successful operations may return public material
within the same clock second. The provider stores mutable verification
state. Private keys stay outside this pool. Every checkout still requires
a fresh storage read, size and digest validation and fingerprint check.

To separate this effect from time under load, I also ran matched
[baseline](results/rotation-v04.json) and [candidate](results/rotation-v05.json)
trials with only eight keys, all at the indicated generation. Each row
uses 24 clients for 20 seconds, with no inventory, schedule changes or
rotations during that interval. All eight timed intervals passed with zero
errors. There was one interval per generation per version.

| Generation | Public bytes per key | v0.4 calls/s | v0.5 calls/s | v0.4 p95 ms | v0.5 p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 22,588 | 1,797 | 1,928 | 22.2 | 20.4 |
| 4 | 63,460 | 1,214 | 1,261 | 30.4 | 29.0 |
| 5 | 77,084 | 727 | 1,108 | 59.1 | 32.6 |
| 9 | 131,580 | 481 | 791 | 86.7 | 45.3 |

Throughput dropped 40% between generations four and five on the old
binary and 12% on the new one. The improvement is consistent with reuse
of larger parsed public keys. Reading larger blobs, parsing private
material and processing historical subkeys remain costs. Generation nine
is a stress case. Consult [protected export limits](operations.md) before
choosing the number of retained subkeys.

## What returned HTTP 500

The [final evidence](results/ha-election-v05.json) compares three planned
step-downs under raw HTTP traffic with three additional step-downs using
the Go SDK. Raw traffic used 24 PGP clients and three rate-limited readers
of a built-in KV canary. No redirects were followed. After an error each
worker closed its connection, waited 50 ms and moved to its next call.
Counts depend on that pacing. Timing starts before requesting step-down.
The readiness probes poll, so timings are observations with polling delay.

| Raw election | New leader serving PGP, ms | All ingress paths serving PGP, ms | 307 | 500 PGP / KV | 503 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,662 | 2,471 | 491 | 31 / 4 | 2 |
| 2 | 1,904 | 2,753 | 530 | 40 / 5 | 8 |
| 3 | 1,660 | 2,486 | 487 | 24 / 3 | 0 |

All 107 HTTP 500s matched the same no-active-cluster-node response.
All ten 503s matched the no-active-Vault-instance response, including one
KV read. The [Vault HTTP handler](https://github.com/hashicorp/vault/blob/main/http/handler.go)
returns these errors during request forwarding and standby handling.
The [HA documentation](https://developer.hashicorp.com/vault/docs/concepts/ha)
describes redirect fallback. All 500s were observed between 1.123 and
1.424 seconds after step-down. None contained a request ID to join to
an audit event. No raw-phase audit error was recorded. The missing IDs
alone cannot establish where processing stopped. The exact response,
KV control and timing together point to Vault's HTTP layer. PGP handler
changes cannot remove these status codes.

Counting the new leader as the only readiness signal would miss 577
unsuccessful responses. Old and new leader addresses both appeared in
redirects. Every last error preceded the observed all-ingress readiness
point. Every node then passed the original fixtures. The [earlier diagnostic
run](results/ha-election-initial.json) remains marked failed because it
encountered five unclassified 503s. Follow-up testing classified that
response and the final harness checks its exact shape.

## Application behavior during three separate elections

The [probe](../scripts/failoverprobe/main.go) used 24 workers, three
TLS endpoints, eight typed calls, 1 KiB inputs, armor and an eight-second
per-call timeout. A transport observer counted attempts independently
of completed calls. The admin stepped down the leader three seconds into
each ten-second trial. The raw trials used binary payloads, a different HTTP
driver and additional KV traffic. The two sets establish failure behavior,
not a matched throughput comparison.

| SDK election | Calls succeeded | Calls requiring retries | HTTP 307 / 500 attempts | Caller errors | Longest call ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 14,364 | 24 | 98 / 16 | 0 | 3,309 |
| 2 | 14,361 | 24 | 98 / 16 | 0 | 3,501 |
| 3 | 14,043 | 24 | 97 / 16 | 0 | 3,267 |

The 42,768 completed calls included 72 that waited for the cluster to
resume forwarding. No 503 reached the SDK in these trials. Its exact 503
policy is covered by deterministic Go tests using the observed response.
[ConfigureFailover](client.md#go-client-failover-handling) is opt-in.
The original HTTPS endpoint receives every attempt. The policy limits
attempts, adds jitter, respects cancellation and declines to replay state
changes or unexpected failures. Caller success still depends on the
endpoint recovering before the deadline. A permanent node outage, a
network partition, or a multi-host ingress change needs separate testing.

## Reproduction

Use absolute paths in VAULT_BIN and VAULT_LICENSE_PATH, a clean local
environment, sufficient free disk space and no concurrent benchmarks.
The scripts start their own disposable nodes. Do not supply a live
cluster token. Save a baseline executable before building the candidate.
Use the corresponding binary at bin/vault-plugin-secrets-pgp for each
soak. For the fixed-depth comparison, VAULT_PGP_BASELINE may point at
an alternate absolute binary path. Run the following in order.

```sh
make build
python3 -I -B scripts/soak.py > soak.json
python3 -I -B scripts/rotation_load.py > rotation.json
go build -trimpath -o bin/failoverprobe ./scripts/failoverprobe
HA_PROBE="$PWD/bin/failoverprobe" python3 -I -B scripts/failover.py > elections.json
```

Check the exit code and the top-level ok field. Each report contains
aggregate data. TLS keys, synthetic fixtures, audit files and temporary
server logs stay inside the disposable lab. The restricted probe token
travels through a private stdin pipe. The servers use one unseal share
and share a local plugin directory, both lab simplifications.
