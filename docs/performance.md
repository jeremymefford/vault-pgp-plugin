# v0.3 single-node performance and scale

For v0.4 use the [three-node measurements](cluster-performance.md). The results below refer to the prior v0.3 build.

All measurements were made on one macOS ARM64 host with 10 logical CPUs, Vault Enterprise 2.2.2+ent, single-node non-dev Raft, loopback HTTP and disposable data. The server, plugin and Python driver shared the machine. See [method and reproduction](benchmark-method.md). These are short end-to-end observations. They do not establish sustained throughput, a production SLO, HA capacity, TLS cost or a worst-case memory bound.

The final runs used the same native executable, file audit enabled, eight provisioning workers and the required composite policy. The 1,500-key runs used 256 calls per ordinary case and eight per large payload or inventory case. The 2,000-key run used 512 and 16 respectively. One inventory operation can span two requests. High percentiles in the small samples equal the observed maximum. Other test processes overlapped part of the 1,500-key hybrid run. The 2,000-key repeat ran separately. Do not infer that one cryptographic suite is faster from these individual samples.

## Final plugin runs

31,929 timed operations including three intentional capacity refusals, 31,926 successes and zero unexpected errors. No sampling errors.

| Run | Plugin SHA-256 prefix | Operations | Elapsed s | Plugin peak MiB | Server peak MiB | First rotation refusal |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [final-hybrid](results/final-hybrid.json) | `28e0e7f5818b` | 8,238 | 102.2 | 116.4 | 817.0 | 19 |
| [final-high](results/final-high.json) | `28e0e7f5818b` | 8,233 | 112.6 | 121.0 | 933.2 | 14 |
| [scale-2000](results/scale-2000.json) | `28e0e7f5818b` | 15,458 | 146.2 | 115.9 | 943.4 | 19 |

### Short 1 KiB bursts

| Run | Clients | Encrypt | Decrypt | Sign | Verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| final-hybrid | 1 | 8.95 / 303 | 9.59 / 208 | 9.19 / 211 | 7.83 / 324 |
| final-hybrid | 4 | 8.23 / 997 | 9.53 / 762 | 8.85 / 759 | 8.72 / 1133 |
| final-hybrid | 16 | 10.89 / 2066 | 11.75 / 1603 | 15.96 / 1496 | 9.61 / 2234 |
| final-hybrid | 32 | 18.74 / 2103 | 55.67 / 1164 | 32.01 / 1309 | 15.80 / 2472 |
| final-high | 1 | 9.68 / 222 | 9.60 / 161 | 9.66 / 165 | 8.77 / 258 |
| final-high | 4 | 8.45 / 855 | 9.56 / 587 | 9.99 / 594 | 9.35 / 800 |
| final-high | 16 | 11.02 / 1798 | 29.08 / 1072 | 20.11 / 1024 | 13.89 / 1736 |
| final-high | 32 | 21.80 / 1786 | 27.76 / 1281 | 28.61 / 1231 | 18.51 / 2019 |
| scale-2000 | 8 | 9.28 / 1791 | 8.74 / 1321 | 9.47 / 1286 | 9.09 / 1618 |
| scale-2000 | 16 | 9.79 / 2451 | 13.25 / 1626 | 15.90 / 1625 | 9.30 / 2534 |
| scale-2000 | 32 | 15.58 / 2670 | 22.11 / 1782 | 22.70 / 1770 | 16.64 / 2621 |
| scale-2000 | 64 | 41.71 / 2305 | 39.79 / 1787 | 43.10 / 1777 | 29.00 / 2754 |

Each cell gives p95 milliseconds / successful operations per second.

### Other workloads, p95 milliseconds

| Workload | Hybrid 1,500 | High 1,500 | Hybrid 2,000 |
| --- | ---: | ---: | ---: |
| Create key in last provisioning interval | 401.77 | 351.70 | 332.31 |
| Scan all keys | 566.59 | 152.71 | 260.27 |
| Read one key at final size | 6.99 | 4.89 | 4.48 |
| Encrypt to 32 recipients | 36.47 | 65.69 | 34.06 |
| Encrypt 1 MiB | 53.47 | 55.11 | 53.44 |
| Decrypt 1 MiB | 52.95 | 53.45 | 54.02 |
| Encrypt 4 MiB | 204.99 | 194.29 | 192.25 |
| Decrypt 4 MiB | 196.03 | 190.32 | 190.24 |
| Decrypt with schedule writes | 124.45 | 124.99 | 222.11 |
| Decrypt with oldest subkey | 22.23 | 30.41 | 21.95 |
| Recover after primary replacement | 18.85 | 25.95 | 18.15 |

## Earlier builds

| Run | Plugin SHA-256 prefix | Operations | Elapsed s | Plugin peak MiB | Server peak MiB | First rotation refusal |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [baseline](results/baseline.json) | `d7f98a881461` | 2,647 | 44.0 | 105.4 | 591.8 | 12 |
| [hybrid](results/hybrid.json) | `14d16dac0538` | 2,654 | 92.9 | 103.5 | 552.1 | 19 |
| [scale-high](results/scale-high.json) | `14d16dac0538` | 4,881 | 87.7 | 113.4 | 933.0 | 14 |

The [baseline](results/baseline.json) and [hybrid candidate](results/hybrid.json) used the same 500-key configuration without file audit, serial generation, 96 ordinary calls and three scans per checkpoint. The candidate predates the final export-budget and staging-capacity checks. The earlier high run used 1,500 keys with file audit. Full SHA-256 hashes and options are in the JSON reports. Run `python3 -I -B scripts/report.py` to verify the recorded counts and regenerate the tables.

| Matched 500-key test | v0.2 p95 ms | v0.3 candidate p95 ms |
| --- | ---: | ---: |
| Add a key during the last 400 | 44.24 | 170.74 |
| Inventory scan | 307.57 | 134.69 |
| Read one key | 2.47 | 1.36 |
| Encrypt for 32 recipients | 74.75 | 36.28 |

Separating metadata from public and private blobs reduced bytes read for metadata requests. The new write protocol persists additional records before committing a key. The observed serial creation cost rose substantially. These runs do not isolate storage or scheduler effects. Provision keys in advance and measure write bursts separately from application crypto.

## Capacity and operational limits

- With two new subkeys per rotation, the first 80 percent warning was generation 15 for hybrid and 11 for high. The last committed generations were 18 and 13, including the original pair. The baseline hybrid stopped at 11. Every test confirmed unchanged generation on refusal, then checked old ciphertext both before and after primary replacement. Certificate growth varies by identities, signatures and imports. Use reported sizes to plan replacement.
- Exportable v6 identities hit a different limit at 16 total private packets. With a primary and seven pairs the next pair exceeds the export work budget. An operator must plan that primary replacement independently of the storage warning.
- The backend admits eight ordinary operations concurrently per mount, with two slots for requests involving passphrases. Single-key writes lock one of 64 stripes. Ring reads take all stripes in order. Inventory reads and periodic passes still enumerate names. Each inventory page lists and sorts names, then reads that page's manifests. Expect write delays during scans and exclusive migration. Avoid polling a whole inventory per application request.
- RSS includes Go heap retention, Vault and Raft activity. The sample interval can miss peaks. Neither a plateau nor a leak can be inferred from these short runs. Large messages were processed serially. Simultaneous 4 MiB requests, concurrent password derivation, large import bursts and prolonged rotation activity need separate resource budgets.
- Validate on the intended hardware with the actual TLS, seal, replication path, audit device and client connection reuse. Measure steady load and a sustained soak with rotation and snapshot activity before adopting a service objective. The 64 clients in the final run are local driver workers sharing a single Vault node.

## Concurrency recommendation

Start deployment testing at 16 concurrent requests per mount, then test 32 against the application's latency budget. At 2,000 hybrid keys, increasing from 32 to 64 clients dropped encryption from 2,670 to 2,305 operations/s and raised its p95 from 15.58 to 41.71 ms. Decryption throughput barely changed while p95 rose from 22.11 to 39.79 ms. A shared-key workload with one schedule write per eight requests reached 222.11 ms p95 at 64 clients. Separate bulk administration from latency-sensitive processing where feasible. The isolated repeat did not reproduce the 55.67 ms decryption p95 at 32 clients from the first hybrid run. The two runs differ in size, duration and competing activity.
