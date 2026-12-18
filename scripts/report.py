#!/usr/bin/env python3
"""Check the recorded scale experiments and render a reproducible comparison."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1] / "docs" / "results"


def load(name):
    run = json.loads((ROOT / (name + ".json")).read_text())
    rows = run["results"]
    errors = [r for r in rows if r["errors"]]
    if (not run["ok"] or run["unexpected_errors"] or run["rss_kib"]["sampling_errors"]
            or sum(r["requests"] for r in rows) != run["measured_requests"]
            or any(r["requests"] != r["successes"] + r["errors"] for r in rows)
            or len(errors) != 1 or errors[0]["operation"] != "rotate"
            or not errors[0]["expected_refusal"] or errors[0]["error_types"] != {"http_400": 1}
            or not run["rotation"]["generations"][-1]["near_storage_limit"]):
        raise ValueError(f"Unexpected results in {name}")
    return run


def find(run, op, **filters):
    row, = [r for r in run["results"] if r["operation"] == op
            and all(r[k] == v for k, v in filters.items())]
    return row


def inventory_table(names):
    print("| Run | Plugin SHA-256 prefix | Operations | Elapsed s | Plugin peak MiB | Server peak MiB | First rotation refusal |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
    for name in names:
        run = load(name)
        rss = run["rss_kib"]["peak"]
        print(f'| [{name}](results/{name}.json) | `{run["plugin_sha256"][:12]}` | '
              f'{run["measured_requests"]:,} | {run["elapsed_seconds"]:.1f} | '
              f'{rss["plugin"]/1024:.1f} | {rss["server"]/1024:.1f} | '
              f'{run["rotation"]["first_refused_generation"]} |')


def main():
    final = ["final-hybrid", "final-high", "scale-2000"]
    runs = [load(name) for name in final]
    if len({r["plugin_sha256"] for r in runs}) != 1:
        raise ValueError("Final binary changed across runs")
    count = sum(r["measured_requests"] for r in runs)
    print("## Final plugin runs\n")
    print(f'{count:,} timed operations including three intentional capacity refusals, '
          f'{count-3:,} successes and zero unexpected errors. No sampling errors.\n')
    inventory_table(final)
    print("\n### Short 1 KiB bursts\n")
    print("| Run | Clients | Encrypt | Decrypt | Sign | Verify |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    for name, run in zip(final, runs):
        for c in run["options"]["concurrency"]:
            values = []
            for op in ("encrypt", "decrypt", "sign", "verify"):
                row = find(run, op, concurrency=c, bytes=1024)
                values.append(f'{row["p95_ms"]:.2f} / {row["requests_per_second"]:.0f}')
            print(f'| {name} | {c} | ' + " | ".join(values) + " |")
    print("\nEach cell gives p95 milliseconds / successful operations per second.\n")
    print("### Other workloads, p95 milliseconds\n")
    print("| Workload | Hybrid 1,500 | High 1,500 | Hybrid 2,000 |")
    print("| --- | ---: | ---: | ---: |")
    for op, label, args in [
            ("generate", "Create key in last provisioning interval", None),
            ("inventory", "Scan all keys", None),
            ("lookup", "Read one key at final size", None),
            ("encrypt-keyring", "Encrypt to 32 recipients", dict(recipients=32)),
            ("encrypt", "Encrypt 1 MiB", dict(bytes=1 << 20)),
            ("decrypt", "Decrypt 1 MiB", dict(bytes=1 << 20)),
            ("encrypt", "Encrypt 4 MiB", dict(bytes=4 << 20)),
            ("decrypt", "Decrypt 4 MiB", dict(bytes=4 << 20)),
            ("mixed", "Decrypt with schedule writes", {}),
            ("decrypt-old-subkey", "Decrypt with oldest subkey", {}),
            ("recover", "Recover after primary replacement", {})]:
        values = []
        for run in runs:
            filters = dict(total_keys=max(run["options"]["keys"])) if args is None else args
            values.append(f'{find(run, op, **filters)["p95_ms"]:.2f}')
        print(f'| {label} | ' + " | ".join(values) + " |")
    print("\n## Earlier builds\n")
    inventory_table(["baseline", "hybrid", "scale-high"])


if __name__ == "__main__":
    main()
