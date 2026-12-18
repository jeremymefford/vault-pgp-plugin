# v0.4 Enterprise cluster load and scale

All three runs used three Vault Enterprise 2.2.2+ent voters with separate
integrated storage, verified TLS, a file audit device and the required
composite policy on a single Apple Silicon host. Each worker maintained
one connection to a fixed voter, spreading calls across all three
listeners. Standbys forward plugin requests. Adding voters provides
quorum and failover. The experiment cannot establish a threefold increase
in crypto capacity. See [Vault HA](https://developer.hashicorp.com/vault/docs/internals/high-availability).

## Workload

The harness initializes disposable servers with a single test share,
generates fresh hybrid keys and uses an application token restricted to
the tested data paths. Administrative writes use separate authorization.
The foreground workload cycles evenly through eight cases on 1 KiB
payloads. It includes individual encryption, decryption, signing,
verification, signed encryption, authenticated decryption, eight-recipient
encryption and metadata lookup. Seven cases target one identity or role,
so this is a hot-key and hot-ring test. The 2,000 keys exercise provisioning,
storage, scheduled scanning and full inventory. They are not a uniformly
random request distribution.

Each phase uses closed-loop clients. Timings include Vault transport,
authorization, audit and response checks. Each timed decryption checks
the original bytes and verified intake also checks the signer's pin.
Verification checks both the decision and signer. Encryption and signing
check a nonempty output in timed calls. Separate full round trips run
through each node before and after the load. The controller checks every
name in every inventory page, verifies the final inventory and waits for
all three applied Raft indexes to reach a captured committed index.
No redirects are followed and no request is automatically retried.

During the 24-client steady phases the controller writes a schedule
roughly every five seconds, scans the entire inventory every other tick
and rotates subkeys every sixth tick. At 2,000 keys the rotation set
includes the main signing and decryption key. Admin timings are separate.
The 40-second election phase requests a planned step-down about halfway
through, with no administrative workload. The readiness interval measures
the time from issuing step-down until a different leader answers the
plugin health check. Client-visible downtime can differ. Errors
are reported across the entire phase. Application-level handoff, retries
and load-balancer health checks can affect client experience.

### Changes tested

1. The baseline is the prior v0.3.0-dev executable. A local Go CPU profile
   of the request benchmark put 26% of sampled CPU under certificate
   loading. Signature checking also cost substantial time. These samples
   describe the in-memory benchmark and include overlapping call stacks.
2. The reads build includes the new policy, a bounded per-mount pool for
   parsed public certificates, one validated ring read per role and at most
   four parallel metadata reads per inventory request. It never pools
   private keys or the request. The eight-recipient in-process benchmark
   moved from 6.35 to 1.05 ms per operation in short 500 ms samples.
   Role operations used six storage reads instead of seven.
3. The final build also stages the public blob, private blob and fingerprint
   hint concurrently. These independent writes must all finish before the
   manifest can commit. Failure leaves the old generation authoritative.
   It retains the same write count. This is most relevant when Raft
   commits dominate latency.

These were sequential runs with identical short and two-minute workload
settings. These were single trials. Other local work, including build, race
and integration tests, overlapped portions of the experiments. In
particular the **64-client burst and early soak** overlapped test and
build work. The expanded run is useful for resource and correctness
testing. Run isolated repetitions for capacity planning. All processes
shared one host, disk and clock. The network is loopback. A five-minute
run cannot establish a leak-free service over days or weeks.

## Results by phase

| Artifact | Keys | Clients | Planned s | Successes | Errors | Successes/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [baseline](results/ha-baseline.json) | 500 | 8 | 10 | 6,605 | 0 | 658.5 | 8.66 | 30.50 | 51.38 |
| [baseline](results/ha-baseline.json) | 500 | 32 | 10 | 12,461 | 0 | 1,244.2 | 22.73 | 46.39 | 76.04 |
| [baseline](results/ha-baseline.json) | 500 | 24 | 120 | 151,298 | 0 | 1,257.5 | 16.57 | 33.62 | 53.00 |
| [reads](results/ha-reads.json) | 500 | 8 | 10 | 8,806 | 0 | 880.3 | 6.81 | 25.09 | 38.38 |
| [reads](results/ha-reads.json) | 500 | 32 | 10 | 18,121 | 0 | 1,809.7 | 16.30 | 28.92 | 39.27 |
| [reads](results/ha-reads.json) | 500 | 24 | 120 | 209,472 | 0 | 1,745.4 | 12.27 | 23.20 | 40.09 |
| [reads step-down](results/ha-reads.json) | 500 | 24 | 40 | 63,048 | 492 | 1,575.8 | 12.69 | 26.77 | 44.98 |
| [final](results/ha-final.json) | 500 | 8 | 10 | 8,161 | 0 | 815.6 | 7.38 | 27.84 | 40.77 |
| [final](results/ha-final.json) | 500 | 32 | 10 | 17,993 | 0 | 1,797.3 | 15.96 | 31.66 | 45.83 |
| [final](results/ha-final.json) | 500 | 24 | 120 | 215,339 | 0 | 1,794.3 | 12.06 | 22.65 | 36.27 |
| [final](results/ha-final.json) | 2,000 | 64 | 20 | 21,185 | 0 | 1,057.0 | 55.94 | 106.60 | 155.46 |
| [final](results/ha-final.json) | 2,000 | 24 | 300 | 412,342 | 0 | 1,374.4 | 15.02 | 34.18 | 55.27 |
| [final step-down](results/ha-final.json) | 2,000 | 24 | 40 | 54,840 | 490 | 1,370.4 | 15.90 | 26.14 | 37.33 |

## Matched 500-key comparison

| Artifact | SHA-256 prefix | Provision 500, s | Creation p95 ms | Inventory p95 ms | Schedule p95 ms | Rotation p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| baseline | `28e0e7f5818b` | 39.57 | 742.85 | 232.12 | 71.72 | 346.03 |
| reads | `5a7902acc3e6` | 38.91 | 720.94 | 110.91 | 115.08 | 335.31 |
| final | `f9bfed1c3b10` | 20.27 | 402.09 | 110.99 | 64.78 | 307.83 |

| Operation | Baseline p95 ms | Reads p95 ms | Final p95 ms |
| --- | ---: | ---: | ---: |
| decrypt | 25.60 | 19.86 | 18.97 |
| decrypt-verify | 30.62 | 22.64 | 21.28 |
| encrypt | 23.29 | 17.48 | 16.44 |
| encrypt-keyring | 44.09 | 29.30 | 28.40 |
| keys | 21.60 | 16.61 | 15.78 |
| sign | 26.34 | 21.12 | 20.02 |
| sign-encrypt | 30.97 | 22.62 | 21.52 |
| verify | 24.20 | 18.02 | 17.21 |

## Election observations

- Reads recorded 1.594 s until new leader readiness and 459 http_307, 33 http_500 during the phase.
- Final recorded 1.657 s until new leader readiness and 458 http_307, 32 http_500 during the phase.

## Five-minute soak

- Plugin RSS across all nodes started at 118.6 MiB, peaked at 135.3 MiB and ended at 135.3 MiB.
- Vault RSS across all nodes started at 1544.8 MiB, peaked at 1548.1 MiB and ended at 1526.6 MiB.
- Background operations included 57 config, 29 inventory, 9 rotate.
- Successful calls by ingress node were node1 140,721, node2 135,805, node3 135,816.

Final steady-state phases totaled 675,020 successful calls with zero errors.

The 2,000-key full inventory under load took 337 ms at the median and
710 ms at p95. This scan still enumerates names once per page and reads
every manifest. At this size, administrative schedule writes measured
85 ms p95 and the nine subkey rotations had a maximum of 401 ms.
The 1,500 additional keys took 70.63 seconds to provision. Both Go race
testing and the emulated Linux check overlapped portions of the expanded
experiment. The first 30-second window of the soak was slower than the
last 30 seconds. The full-run percentiles include the slower periods.

## Interpretation

The final two-minute run at 500 keys completed 42.7% more successful
operations per second than baseline. Overall p95 decreased by 32.6%.
Provisioning 500 keys took 48.8% less time. The read optimization accounts
for most of the steady-state improvement, while concurrent staging had
its clearest effect on provisioning. Inventory and rotation p95 in the
matched run are maxima of just 12 and four observations, respectively.
Schedule write p95 increased on the intermediate build and then improved.
Repeat the tests before assigning an objective to these small samples.

For a similar mixed workload start qualification near 24 clients per
mount and test 32 against application deadlines. At 2,000 keys, 64
clients showed higher latency and lower throughput than the longer
24-client phase. Those runs had different durations, background and
competing work. Measure queueing on the deployment before choosing a client limit. Avoid using the inventory endpoint in the
application's hot path. Bound management concurrency, monitor the old
subkey count and verify historical decryption during load.

The election is a separate availability issue. Do not silently include
redirects as successes, or automatically replay state changes. Recheck
revision and fingerprint after an ambiguous write. The raw step-down
run did not exercise a production load balancer. All ingress checks,
old ciphertext decryption, role verification and Raft convergence passed
after leadership changed. See the [operations guide](operations.md) and
[reproduction instructions](benchmark-method.md#three-node-tls-test).
