#!/usr/bin/env python3
"""Compare identical generation depths, with no writes during timed traffic."""
import datetime
import json
import os
from pathlib import Path
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cluster_load import cluster, exercise, fixtures, progress
from performance import key
from raft_test import check, Failure, leader, SOURCE


def run(report):
    source = Path(os.environ.get("VAULT_PGP_BASELINE", SOURCE))
    check(source.is_absolute() and source.is_file(), "Provide an absolute plugin path")
    report.update(generations=[], profile="pqc-hybrid")
    with cluster(report, source) as (nodes, token, _):
        first = leader(nodes)
        for i in range(8):
            first.plugin("keys/"+key(i), {"profile": "pqc-hybrid"})
        tasks, validate = fixtures(first)
        previous = 1
        for target in (1, 4, 5, 9):
            for step in range(previous+1, target+1):
                for i in range(8):
                    data = first.plugin("keys/"+key(i)+"/rotate", {})
                    check(data["generation"] == step, "Rotation failed")
            previous = target
            status = [first.plugin("keys/"+key(i)+"/pqc-status") for i in range(8)]
            sizes = [row["public_bytes"] for row in status]
            for n in nodes:
                validate(n)
            progress(f"Generation {target}, public certificates {min(sizes)} to {max(sizes)} bytes")
            row = exercise(nodes, token, tasks, 24, 20, 8, False, False)
            row.update(generation=target, public_bytes=sizes)
            report["generations"].append(row)
            check(not row["errors"] and len(row["by_operation"]) == 8, "Traffic failed")
            for n in nodes:
                validate(n)
        report["ok"] = True


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    report = {"ok": False, "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        run(report)
    except (Exception, KeyboardInterrupt) as exc:
        report["failure"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        progress(report["failure"])
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(int(not report["ok"]))
