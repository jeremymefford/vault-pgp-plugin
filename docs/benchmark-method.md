# Single-node Vault benchmark

Run `scripts/performance.py` from this checkout with Python 3.9 or newer,
a local Vault Enterprise binary and license, and a native build of
`bin/vault-plugin-secrets-pgp`. The script uses the Python standard library,
the adjacent Raft test helper and the system `ps` command. It needs permission
to start Vault, bind loopback sockets and sample its own server process group.

## Run

Set the two absolute paths in your shell. The example passes the license path
to the disposable server and avoids inheriting an existing Vault client session.
Use a short, private temporary path if the local plugin socket path is too long.

```sh
export VAULT_BIN=/absolute/path/to/vault
export VAULT_LICENSE_PATH=/absolute/path/to/vault.hclic
env -i PATH="$PATH" TMPDIR=/tmp \
  VAULT_BIN="$VAULT_BIN" VAULT_LICENSE_PATH="$VAULT_LICENSE_PATH" \
  python3 -I -B scripts/performance.py > benchmark.json
```

Each invocation creates a fresh, non-dev, single-node integrated-storage
cluster on random IPv4 loopback ports. The script initializes and unseals it
with a disposable single share, registers a copy of the plugin by SHA-256
and mounts it with the required PQ policy. The direct HTTP client uses a
temporary root token, without TLS, external proxies or redirects. File auditing is optional. It uses generated keys and random input.
Server logs are discarded. Temporary data and the dedicated process group
are cleaned up on normal exit, errors and handled interruptions.

Place overrides before `python3` in the command above.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VPGP_WRITERS` | `1` | Concurrent key creation workers, 1 to 16. |
| `VPGP_AUDIT` | `0` | Set to 1 to enable a temporary Vault file audit device. |
| `VPGP_PROFILE` | `pqc-hybrid` | Choose `pqc-hybrid` or `pqc-high` for all generated keys. |
| `VPGP_KEYS` | `1,10,100,500` | Comma-separated inventory checkpoints, each from 1 to 2,000. |
| `VPGP_CONCURRENCY` | `1,4,16` | Comma-separated worker counts from 1 to 64. |
| `VPGP_REQUESTS` | `32` | Requests per ordinary case, from 1 to 10,000. Each worker gets at least one request. |
| `VPGP_LARGE_REQUESTS` | `3` | Requests per inventory and large payload case, from 1 to 100. |

For a quick wiring check, use `VPGP_KEYS=1,10 VPGP_CONCURRENCY=1,4 VPGP_REQUESTS=2 VPGP_LARGE_REQUESTS=1`.
Use separate invocations for the two profiles. Keep the same binary, machine,
storage location and options when comparing runs.

## Workloads in execution order

1. Generate keys with the selected number of writers up to each requested checkpoint. Each
   `generate` row covers the additional keys since the previous checkpoint.
   Measure a full inventory scan across all pages and a series of single-key reads cycling from
   key zero. Small runs still provision at least 32 keys for the recipient tests.
2. Encrypt, decrypt, sign and verify 1 KiB at each configured concurrency.
   Encrypt and decrypt 1 MiB and 4 MiB with one worker. Each payload size has
   an untimed encrypt/decrypt round trip first. Binary OpenPGP data travels
   as base64 in JSON. Large input fields use ordered 512 KiB string fragments.
   The client prepares inputs and reference ciphertexts outside timed loops.
3. Encrypt 1 KiB to keyrings of 1, 8 and 32 recipients with one worker.
   Before each case, confirm that the final member decrypts a sample.
4. At the largest configured concurrency, send at least eight requests.
   Every eighth request, starting at index zero, updates the same key's
   rotation schedule, alternating between disabled and daily. Other requests
   decrypt a 1 KiB message under that key. The mixed row aggregates both.
5. Rotate subkeys sequentially until the first refusal, with a 64-attempt
   safety cap. Record serialized record and certificate lengths at each
   generation. A refusal is expected only for HTTP 400 with the preceding
   near-limit flag set and the stored generation unchanged. Verify decryption
   using the original ciphertext. Replace the primary, check that its
   fingerprint changed and measure recovery with the original generation
   and fingerprint. Primary replacement and status probes are untimed.

## Reading the JSON

Standard output contains one JSON object. Check the exit status and `ok`
first. A failed setup or invariant may leave only partial results. The
report records UTC start, elapsed wall time, system and runtime versions,
logical CPU count, plugin binary digest, options and individual result rows.
A scan counts as one measured operation even when it needs multiple HTTP requests. Counts exclude startup, untimed setup and validation probes.

- Each worker makes synchronous requests on fresh HTTP connections. Workers
  start together and take every Nth request for N workers. Latency includes
  connection setup, JSON processing, the server and plugin call, and the
  response check. The timer is monotonic. There are no automatic retries.
- `p50_ms`, `p95_ms` and `p99_ms` use nearest rank over successful calls
  only. Empty distributions yield JSON null. With few samples the high
  percentiles often equal the maximum. Increase counts and repeat runs before
  drawing conclusions about tail latency.
- `requests_per_second` divides successes by elapsed batch seconds, including
  time spent on failures. Each row reports attempted requests, successes,
  errors and error categories. The expected rotation refusal remains visible
  in its row and is excluded from `unexpected_errors`.
- `rss_kib` reports resident memory in KiB immediately after mount, at the
  end and at sampled peaks. The sampler runs approximately every 250 ms and
  selects the server's isolated process group. It reports Vault, plugin and
  simultaneous group totals separately. Independent peaks may occur at
  different times. Summed RSS can double-count shared pages. Short spikes
  can fall between samples. Check the sample and sampling-error counts.
- This is an end-to-end local workload. CPU contention from the Python client,
  storage latency, Vault startup, caching and the sequence of cases all
  affect results. Production TLS, audit, ACL and multi-node replication costs
  require separate measurements.

## Three-node TLS test

The separate [cluster load driver](../scripts/cluster_load.py) needs
Python 3.9+, an OpenSSL CLI with `req -addext`, `ps`, a matching native
plugin build, and absolute paths for the Enterprise executable and license.
Run from a dedicated test host. Allow disk for three Raft stores and
multi-gigabyte temporary file audit output. The controller creates three
isolated local nodes and never contacts a configured Vault address.

```sh
make build
env -i PATH="$PATH" TMPDIR=/tmp \
  VAULT_BIN="$VAULT_BIN" VAULT_LICENSE_PATH="$VAULT_LICENSE_PATH" \
  HA_KEYS=500 HA_SECONDS=120 HA_GROW=2000 HA_SOAK=300 HA_STEPDOWN=1 \
  python3 -I -B scripts/cluster_load.py > cluster.json
```

Use `HA_PROFILE=pqc-high` for an optional second suite. Without overrides
the driver stops after 500 keys, two short bursts and a 120-second
mixed phase. Growth adds a 64-client burst and an additional soak at the
larger inventory. Step-down is optional and is a distinct final phase.
The maximum configured key count is 5,000 and the phase time cap is 1,800
seconds. The driver exits on correctness failures. Check phase error
counts even if the report says `ok`. Selected transient statuses during
step-down are recorded and allowed through to post-election validation.

Use `python3 -I -B scripts/cluster_report.py` to validate the saved
experiments and reproduce the tables. Optional `--plugin PATH` verifies
the measured macOS artifact's digest. Each number in a 10-second window
counts completions. The last partial window can include requests that
finished after the scheduled deadline. Per-operation and per-node metrics
use successful calls. Error types and total attempts are at phase level.
