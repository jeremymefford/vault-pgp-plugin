#!/usr/bin/env python3
"""Validate cluster experiment totals and render the phase-6 evidence tables."""
from pathlib import Path
import argparse
import hashlib
import json

ROOT = Path(__file__).resolve().parents[1]


def validate(test, message):
    if not test:
        raise ValueError(message)


def load(name):
    report = json.loads((ROOT / "docs/results" / f"ha-{name}.json").read_text())
    validate(report["ok"] and report["caught_up"] and report["voters"] == 3, "Incomplete HA run")
    validate(report["tls"] and report["audit"] == "file", "Unexpected transport or audit mode")
    validate(all(not s["errors"] for s in report["setup"]), "Setup error")
    validate(sum(s["successes"] for s in report["setup"]) == report.get("final_keys", report["keys"]),
             "Key count mismatch")
    for row in report["phases"]:
        validate(row["successes"] + row["errors"] == row["requests"], "Invalid totals")
        validate(sum(row["error_types"].values()) == row["errors"], "Error accounting mismatch")
        validate(row["seconds"] >= row["duration"], "Short phase")
        validate(sum(w["successes"] for w in row["windows"]) == row["successes"], "Missing time window")
        validate(len(row["by_node"]) == 3 and len(row["by_operation"]) == 8, "Incomplete workload")
        for field in ("by_node", "by_operation"):
            validate(sum(v["successes"] for v in row[field].values()) == row["successes"], "Missing successes")
        if not row["leadership_change_seconds"]:
            validate(row["errors"] == 0, "Steady-state error")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plugin", type=Path, help="Compare supplied macOS binary to the measured final SHA-256")
    args = parser.parse_args()
    runs = {name: load(name) for name in ("baseline", "reads", "final")}
    final = runs["final"]
    if args.plugin:
        validate(hashlib.sha256(args.plugin.read_bytes()).hexdigest() == final["plugin_sha256"], "Binary changed")
    validate(len(final["phases"]) == 6 and final["final_keys"] == 2000, "Missing scale phase")
    for run in runs.values():
        validate(run["profile"] == "pqc-hybrid" and run["keys"] == 500 and run["vault"] == final["vault"],
                 "Mismatched experiment")
        validate([(p["clients"], p["duration"]) for p in run["phases"][:3]] == [(8, 10), (32, 10), (24, 120)],
                 "Unmatched comparison")
    print("## Results by phase\n")
    print("| Artifact | Keys | Clients | Planned s | Successes | Errors | Successes/s | p50 ms | p95 ms | p99 ms |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name, run in runs.items():
        for row in run["phases"]:
            case = name + (" step-down" if row["leadership_change_seconds"] else "")
            print(f'| [{case}](results/ha-{name}.json) | {row.get("keys", 500):,} | {row["clients"]} | '
                  f'{row["duration"]} | {row["successes"]:,} | {row["errors"]:,} | {row["requests_per_second"]:,.1f} | '
                  f'{row["p50_ms"]:.2f} | {row["p95_ms"]:.2f} | {row["p99_ms"]:.2f} |')
    print("\n## Matched 500-key comparison\n")
    print("| Artifact | SHA-256 prefix | Provision 500, s | Creation p95 ms | Inventory p95 ms | Schedule p95 ms | Rotation p95 ms |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
    for name, run in runs.items():
        creation = run["setup"][0]
        bg = run["phases"][2]["background"]
        print(f'| {name} | `{run["plugin_sha256"][:12]}` | {creation["seconds"]:.2f} | {creation["p95_ms"]:.2f} | '
              f'{bg["inventory"]["p95_ms"]:.2f} | {bg["config"]["p95_ms"]:.2f} | {bg["rotate"]["p95_ms"]:.2f} |')
    print("\n| Operation | Baseline p95 ms | Reads p95 ms | Final p95 ms |")
    print("| --- | ---: | ---: | ---: |")
    for op in sorted(final["phases"][2]["by_operation"]):
        cells = [f'{run["phases"][2]["by_operation"][op]["p95_ms"]:.2f}' for run in runs.values()]
        print(f'| {op} | ' + ' | '.join(cells) + ' |')
    print("\n## Election observations\n")
    for name in ("reads", "final"):
        row = runs[name]["phases"][-1]
        elapsed, = row["leadership_change_seconds"]
        codes = ", ".join(f"{v} {k}" for k, v in row["error_types"].items()) or "no errors"
        print(f'- {name.capitalize()} recorded {elapsed:.3f} s until new leader readiness and {codes} during the phase.')
    burn = final["phases"][4]
    validate(burn["duration"] == 300 and burn["keys"] == 2000, "Incomplete soak")
    print("\n## Five-minute soak\n")
    for k in ("plugin_total_kib", "vault_total_kib"):
        values = [s[k]/1024 for s in burn["rss"]]
        print(f'- {k.split("_")[0].capitalize()} RSS across all nodes started at {values[0]:.1f} MiB, '
              f'peaked at {max(values):.1f} MiB and ended at {values[-1]:.1f} MiB.')
    print("- Background operations included " + ", ".join(f'{v["successes"]} {k}' for k, v in burn["background"].items()) + ".")
    print("- Successful calls by ingress node were " + ", ".join(f'{k} {v["successes"]:,}' for k, v in burn["by_node"].items()) + ".")
    total = sum(r["successes"] for r in final["phases"] if not r["leadership_change_seconds"])
    print(f'\nFinal steady-state phases totaled {total:,} successful calls with zero errors.')


if __name__ == "__main__":
    main()
