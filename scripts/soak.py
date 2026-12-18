#!/usr/bin/env python3
"""Isolated steady-state Enterprise soak. Uses only fresh temporary loopback nodes."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cluster_load import cluster, fixtures, scan, progress, sample
from performance import key, classify, measure
from raft_test import check, Failure, leader, wait

now = time.monotonic


class Timings:
    """Bound space independently of request count. Bins are upper bounds in 0.1 ms."""
    def __init__(self):
        self.hist = Counter()
        self.errors = Counter()
        self.maximum = 0

    def record(self, elapsed, error=None):
        if error:
            self.errors[error] += 1
            return
        self.maximum = max(self.maximum, elapsed)
        self.hist[min(600001, math.ceil(elapsed * 10000))] += 1

    def row(self):
        count = sum(self.hist.values())
        row = dict(successes=count, errors=sum(self.errors.values()), error_types=dict(self.errors),
                   max_ms=round(1000*self.maximum, 3))
        total = 0
        for bucket, number in sorted(self.hist.items()):
            total += number
            for p in (50, 95, 99):
                if total*100 >= p*count:
                    row.setdefault(f"p{p}_ms", bucket/10 if bucket <= 600000 else row["max_ms"])
        return row


def usage(nodes):
    # Collect only numeric aggregates. Do not store unrelated processes or arguments.
    groups = {n.process.pid for n in nodes}
    text = subprocess.check_output(["ps", "-A", "-o", "pid=,pgid=,pcpu="], env={"PATH": os.defpath},
                                   timeout=5, stderr=subprocess.DEVNULL).decode()
    owned = other = 0
    for row in text.splitlines():
        pid, group, percent = row.split()
        if int(pid) == os.getpid() or int(group) in groups:
            owned += float(percent)
        else:
            other += float(percent)
    return dict(workload_cpu_pct=round(owned, 1), other_cpu_pct=round(other, 1))


def soak(report, nodes, token, tasks, seconds, keys):
    clients = 24
    gate = threading.Barrier(clients + 1, timeout=30)
    stop = threading.Event()
    all_calls = Timings()
    operations, ingress, minutes, admin = [defaultdict(Timings) for _ in range(4)]
    start = end = 0
    lock = threading.Lock()
    active = leader(nodes)
    audit = active.directory.parent / "audit.json"

    def worker(i):
        node = nodes[i % len(nodes)]
        headers = {"X-Vault-Token": token, "Content-Type": "application/json"}
        conn = node.connect()
        try:
            conn.connect()
            gate.wait()
            seq = i
            while not stop.is_set():
                path, payload, test = tasks[seq % len(tasks)]
                seq += 1
                begin = now()
                if begin >= end:
                    return
                error = None
                try:
                    conn.request("POST" if payload else "GET", "/v1/pgp/" + path, payload, headers)
                    response = conn.getresponse()
                    body = response.read()
                    check(response.status == 200, "HTTP " + str(response.status))
                    check(test(json.loads(body)["data"]), "Result mismatch")
                except Exception as exc:
                    error = classify(exc)
                    conn.close()
                elapsed = now() - begin
                with lock:
                    for group in (all_calls, operations[path.split("/")[0]], ingress[node.directory.name],
                                  minutes[int((begin-start)//60)]):
                        group.record(elapsed, error)
                if error:
                    stop.wait(0.05)
        finally:
            conn.close()

    def manage(op, action):
        begin = now()
        check(action(), "Administrative operation failed")
        admin[op].record(now()-begin)

    report.update(clients=clients, rss=[], timed_start=datetime.datetime.now(datetime.timezone.utc).isoformat())
    with ThreadPoolExecutor(max_workers=clients) as pool:
        jobs = [pool.submit(worker, i) for i in range(clients)]
        try:
            start = now()
            end = start+seconds
            gate.wait()
            tick = 0
            while now() < end:
                check(all(not f.done() or f.exception() is None for f in jobs), "Worker stopped")
                check(active.active(), "Unexpected election")
                check(shutil.disk_usage(audit.parent).free > 5 << 30, "Insufficient free space")
                reading = dict(at_s=round(now()-start, 2), audit_bytes=audit.stat().st_size,
                               **sample(nodes), **usage(nodes))
                report["rss"].append(reading)
                if tick and tick % 12 == 0:
                    with lock:
                        info = all_calls.row()
                    progress(f'{reading["at_s"]}s, {info["successes"]} successful, {info["errors"]} failed, '
                             f'plugin RSS {reading["plugin_total_kib"]} KiB')
                period = 86400 if tick % 2 else 0
                manage("config", lambda: active.plugin("keys/"+key(0)+"/config",
                       {"rotation_period": period})["rotation_period"] == period)
                if tick % 2 == 0:
                    manage("inventory", lambda: scan(active, keys))
                if tick % 6 == 5:
                    # With both usages, keep each primary below its measured capacity.
                    index = (tick // 6) % 8
                    manage("rotate", lambda: active.plugin("keys/"+key(index)+"/rotate", {})["generation"]
                           == 2 + tick // 48)
                tick += 1
                stop.wait(max(0, min(start+5*tick, end)-now()))
            for job in jobs:
                job.result()
        finally:
            stop.set()
            elapsed = now() - start
            with lock:
                def rows(groups):
                    return {k: v.row() for k, v in sorted(groups.items())}
                report.update(elapsed_seconds=round(elapsed, 4), foreground=all_calls.row(),
                              by_operation=rows(operations), by_node=rows(ingress), minutes=rows(minutes),
                              admin=rows(admin), audit_bytes=audit.stat().st_size)
    report["ops_per_second"] = round(report["foreground"]["successes"]/elapsed, 2)
    check(len(minutes) == seconds//60 and len(ingress) == 3 and len(operations) == 8, "Incomplete traffic")
    check(elapsed >= seconds and not report["foreground"]["errors"], "Soak failed")


def main(report):
    seconds = int(os.getenv("SOAK_SECONDS", "1800"))
    check(60 <= seconds <= 2400 and seconds % 60 == 0, "Use whole minutes up to 40")
    keys = 2000
    report.update(duration_seconds=seconds, keys=keys, profile="pqc-hybrid", setup=[])
    with cluster(report) as (nodes, token, _):
        first = leader(nodes)
        def create(i):
            return first.plugin("keys/"+key(i), {"profile": "pqc-hybrid"})["generation"] == 1
        result = measure(report["setup"], "generate", create, keys, 8)
        check(not result["errors"], "Provisioning failed")
        tasks, validate = fixtures(first)
        for n in nodes:
            validate(n)
        check(scan(first, keys), "Initial inventory mismatch")
        progress(f"Starting {seconds}s continuous traffic with {keys} keys")
        soak(report, nodes, token, tasks, seconds, keys)
        for n in nodes:
            validate(n)
        check(scan(first, keys), "Final inventory mismatch")
        report["post_checks"] = True
        target = first.api("sys/leader")["raft_committed_index"]
        wait("applied index", lambda: all(n.api("sys/leader")["raft_applied_index"] >= target for n in nodes))
        report.update(caught_up=True, post_checks=True, ok=True)
        progress("Soak and three-node post-checks passed")


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    report = {"ok": False}
    try:
        main(report)
    except (Exception, KeyboardInterrupt) as exc:
        report["failure"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        progress(report["failure"])
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(int(not report["ok"]))
