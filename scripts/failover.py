#!/usr/bin/env python3
"""Observe planned Enterprise leader changes with parallel PGP and built-in KV traffic."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cluster_load import cluster, fixtures, progress
from performance import classify, key
from raft_test import check, Failure, leader, wait

now = time.monotonic

# Match fixed diagnostics only. No request data, identifiers, raw errors or
# log text survive the temporary directory.
CATEGORIES = [
    "local node not active but active cluster node not found",
    "no active vault instance found", "no active node", "no active leader",
    "active cluster node not found", "failed to forward", "forwarding request",
    "request forwarding", "failed to get lock", "failed to determine",
    "failed to look up", "failed to lookup", "context canceled", "context deadline exceeded",
    "connection refused", "connection reset", "transport is closing", "rpc error",
    "client connection is closing", "plugin is shut down", "plugin exited",
    "logical backend", "server is not yet initialized", "vault is sealed",
    "node is not the leader", "vault is in standby mode", "vault is in standby", "vault is in a bad state",
    "vault is currently in standby mode", "vault is in performance standby", "no cluster leader",
    "node is sealed", "vault is not active", "standby", "forwarding", "service unavailable",
    "permission denied", "node is not active", "internal error", "openpgp operation failed",
]


def category(body):
    value = body.decode("utf-8", "replace").lower()
    for label in CATEGORIES:
        if label in value:
            return label
    return "unclassified"


def traffic(nodes, token, tasks, halted, sync, i):
    n = nodes[i % 3]
    control = i >= 24
    conn = n.connect()
    headers = {"X-Vault-Token": token, "Content-Type": "application/json"}
    events, good = [], Counter()
    try:
        conn.connect()
        sync.wait()
        seq = i
        while not halted.is_set():
            if control:
                path, payload, valid = "control/canary", None, lambda d: d["ok"] == "synthetic"
            else:
                path, payload, valid = tasks[seq % len(tasks)]
                path = "pgp/" + path
            seq += 1
            started = now()
            code, cause, request_id = None, "", None
            try:
                conn.request("POST" if payload else "GET", "/v1/" + path, payload, headers)
                response = conn.getresponse()
                body = response.read()
                code = response.status
                if code == 200:
                    check(valid(json.loads(body)["data"]), "Invalid result")
                    good["kv" if control else "pgp"] += 1
                    if control:
                        halted.wait(.01)
                    continue
                if code == 307:
                    candidates = [node.directory.name for node in nodes
                                  if response.getheader("Location") == node.address + "/v1/" + path]
                    cause = "to_" + candidates[0] if candidates else "other_redirect"
                else:
                    cause = category(body)
                    if code == 503 and body.strip() != b'{"errors":["no active Vault instance found"]}':
                        cause = "other_shape_" + cause
                    if code == 500 and body.strip() != b'{"errors":["local node not active but active cluster node not found"]}':
                        cause="other_shape_"+cause
                    try:
                        request_id = json.loads(body).get("request_id")
                    except (ValueError, AttributeError):
                        pass
            except Exception as exc:
                code, cause = 0, classify(exc)
            events.append((n.directory.name, path.split("/")[1] if not control else "kv", code, cause,
                           started, now(), request_id))
            conn.close()
            halted.wait(.05)
    finally:
        conn.close()
    return good, events


def analyze(events, start, success):
    codes, causes, nodes, operations, groups = [Counter() for _ in range(5)]
    times = []
    for node, op, code, cause, begin, end, _ in events:
        codes[str(code)] += 1
        if code == 500:
            causes[cause] += 1
            nodes[node] += 1
            operations[op] += 1
            groups["kv" if op == "kv" else "pgp"] += 1
            times.append(round((end-start)*1000, 1))
    return dict(successes=dict(success), status=dict(codes), causes_500=dict(causes), ingress_500=dict(nodes),
                operations_500=dict(operations), families_500=dict(groups),
                first_500_ms=min(times, default=None), last_500_ms=max(times, default=None),
                causes_503=dict(Counter(e[3] for e in events if e[2]==503)),
                operations_503=dict(Counter(e[1] for e in events if e[2]==503)),
                redirects=dict(Counter(e[3] for e in events if e[2]==307)),
                last_error_ms=round((max((e[5] for e in events),default=start)-start)*1000,1),
                errors_before_step=sum(e[5] < start for e in events))


def raw_trial(nodes, token, tasks):
    active = leader(nodes)
    stop = threading.Event()
    barrier = threading.Barrier(28, timeout=20)
    with ThreadPoolExecutor(max_workers=27) as pool:
        jobs = [pool.submit(traffic, nodes, token, tasks, stop, barrier, i) for i in range(27)]
        try:
            barrier.wait()
            time.sleep(3)
            t0 = now()
            active.api("sys/step-down", {})
            current = leader([n for n in nodes if n != active])
            wait("plugin ready", lambda: current.api("pgp/health", transient=True))
            ready = now()
            wait("all ingress", lambda: all(n.api("pgp/health", transient=True) for n in nodes))
            all_ready = now()
            time.sleep(4)
        finally:
            stop.set()
    successes, events = Counter(), []
    for job in jobs:
        good, failures = job.result()
        successes.update(good)
        events.extend(failures)
    result = analyze(events, t0, successes)
    result.update(old=active.directory.name, new=current.directory.name, ready_ms=round((ready-t0)*1000, 1),
                  all_ready_ms=round((all_ready-t0)*1000,1),
                  errors_after_leader_ready=sum(e[5] > ready for e in events),
                  errors_after_grace=sum(e[5] > all_ready+.5 for e in events))
    return result, {e[6] for e in events if e[2] == 500 and e[6]}


def evidence(nodes, ids):
    matches, categories = Counter(), Counter()
    with (nodes[0].directory.parent/"audit.json").open("rb") as fh:
        for line in fh:
            entry = json.loads(line)
            if entry.get("request", {}).get("id") in ids:
                matches[entry["type"]] += 1
            if entry.get("error"):
                categories[category(line)] += 1
    records = {}
    for node in nodes:
        labels = Counter()
        with (node.directory/"server.log").open("rb") as fh:
            for line in fh:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("@level") in ("error", "warn"):
                    labels[category(line)] += 1
        records[node.directory.name] = dict(labels)
    return dict(server_warnings_errors=records, audit_errors=dict(categories), response_ids_500=len(ids),
                matching_audit_records=dict(matches))


def sdk_trial(probe, nodes, token):
    active = leader(nodes)
    cfg = dict(addresses=[n.address for n in nodes], ca=str(active.directory.parent/"tls.pem"),
               token=token, key=key(0), pin=active.plugin("keys/"+key(0))["fingerprint"])
    with subprocess.Popen([probe], env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, cwd=active.directory) as process:
        try:
            process.stdin.write(json.dumps(cfg).encode())
            process.stdin.close()
            check(select.select([process.stdout], [], [], 30)[0] and process.stdout.readline() == b"ready\n",
                  "Go client setup failed")
            time.sleep(3)
            t0 = now()
            active.api("sys/step-down", {})
            current = leader([n for n in nodes if n != active])
            wait("plugin ready", lambda: current.api("pgp/health", transient=True))
            ready = now()
            check(process.wait(timeout=30) == 0, "Go probe failed")
            row = json.load(process.stdout)
            row.update(old=active.directory.name, new=current.directory.name, ready_ms=round((ready-t0)*1000, 1))
            return row
        finally:
            if process.poll() is None:
                process.kill()


def run(report):
    with cluster(report, diagnostics=True) as (nodes, token, _):
        first = leader(nodes)
        for i in range(8):
            first.plugin("keys/"+key(i), {"profile": "pqc-hybrid"})
        tasks, validate = fixtures(first)
        for n in nodes:
            validate(n)
        ids = set()
        report["raw"] = []
        for i in range(3):
            row, seen = raw_trial(nodes, token, tasks)
            report["raw"].append(row)
            ids.update(seen)
            progress(json.dumps(row, sort_keys=True))

            for n in nodes:
                validate(n)
        report["diagnostics"] = evidence(nodes, ids)
        if "HA_PROBE" in os.environ:
            probe = Path(os.environ["HA_PROBE"])
            check(probe.is_absolute() and probe.is_file(), "Provide absolute probe path")
            report["sdk"] = []
            for i in range(3):
                row = sdk_trial(probe, nodes, token)
                report["sdk"].append(row)
                progress(json.dumps(row, sort_keys=True))
                for n in nodes:
                    validate(n)
            check(all(not r["errors"] and r["retried_successes"] > 0 and r["successes"] == r["http_status"].get("200")
                      for r in report["sdk"]), "Client failover check failed")
        check(all(r["errors_before_step"] == 0
                  and r["errors_after_grace"] == 0 for r in report["raw"]), "Error outside transition")
        check(all(set(r["status"]) <= {"307", "500", "503"}
                  and set(r["causes_500"]) <= {"local node not active but active cluster node not found"}
                  and set(r["causes_503"]) <= {"no active vault instance found"}
                  and "other_redirect" not in r["redirects"] for r in report["raw"]), "Unexpected status or error")
        report["ok"] = True


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    os.umask(0o077)
    report = {"ok": False, "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        run(report)
    except (Exception, KeyboardInterrupt) as exc:
        report["failure"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        progress(report["failure"])
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(int(not report["ok"]))
