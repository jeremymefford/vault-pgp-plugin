#!/usr/bin/env python3
"""Bounded load on a new three-voter Enterprise Raft cluster. No existing Vault addresses."""
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from performance import classify, metrics, measure, key
from raft_test import check, Failure, leader, Node, PLUGIN, SOURCE, wait

clock = time.monotonic


def progress(message):
    print(message, file=sys.stderr, flush=True)


@contextmanager
def cluster(report, source=SOURCE, *, diagnostics=False):
    vault = Path(os.environ["VAULT_BIN"])
    license_path = Path(os.environ["VAULT_LICENSE_PATH"])
    check(all(p.is_absolute() and p.is_file() for p in (vault, license_path)), "Absolute server and license paths required")
    with tempfile.TemporaryDirectory(prefix="vpgp-ha-") as temp:
        root = Path(temp).resolve()
        env = dict(PATH=os.environ["PATH"], HOME=temp, TMPDIR=temp)
        version = subprocess.check_output([vault, "version"], env=env).decode().split()[1]
        check("+ent" in version, "Enterprise required")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "tls.key", "-out", "tls.pem"], cwd=root, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        env["VAULT_LICENSE_PATH"] = str(license_path)
        (root / "plugins").mkdir()
        binary = root / "plugins" / PLUGIN
        shutil.copy(source, binary)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        report.update(vault=version, plugin_sha256=digest, tls=True, audit="file", voters=3,
                      os=platform.system(), arch=platform.machine(), cpus=os.cpu_count())
        nodes = [Node(root, n, vault, env, tls=True) for n in range(1, 4)]
        if diagnostics:
            for n in nodes:
                n.diagnostics = True
        first = nodes[0]
        try:
            first.start()
            init = first.api("sys/init", {"secret_shares": 1, "secret_threshold": 1})
            share = init["keys_base64"][0]
            for node in nodes:
                node.token = init["root_token"]
            first.unseal(share)
            leader([first])
            for node in nodes[1:]:
                node.start()
                joined = node.api("sys/storage/raft/join", {"leader_api_addr": first.address,
                                  "leader_ca_cert": (root / "tls.pem").read_text()}, token=False)
                check(joined.get("joined"), "Join failed")
                node.unseal(share)
            def voters():
                peers = first.api("sys/storage/raft/configuration")["data"]["config"]["servers"]
                return {p["node_id"] for p in peers if p["voter"]} == {n.directory.name for n in nodes}
            wait("three voters", voters, timeout=90)
            first.api("sys/plugins/catalog/secret/pgp", {"command": PLUGIN, "sha256": digest})
            first.api("sys/mounts/pgp", {"type": "pgp"})
            first.api("sys/audit/load", {"type": "file", "options": {"file_path": str(root / "audit.json")}})
            paths = ["encrypt/+", "decrypt/+", "verify/+", "sign/+", "decrypt-verify/ops",
                     "sign-encrypt/ops", "encrypt-keyring/multi"]
            policy = '\n'.join('path "pgp/' + p + '" { capabilities = ["update"] }' for p in paths)
            policy += '\npath "pgp/keys/+" { capabilities = ["read"] }'
            if diagnostics:
                first.api("sys/mounts/control", {"type": "kv", "options": {"version": "1"}})
                first.api("control/canary", {"ok": "synthetic"})
                policy += '\npath "control/canary" { capabilities = ["read"] }'
            first.api("sys/policies/acl/load", {"policy": policy})
            token = first.api("auth/token/create", {"policies": ["load"], "ttl": "2h"})["auth"]["client_token"]
            for n in nodes:
                health = wait("mount readiness", lambda: n.api("pgp/health", transient=True))
                check(health["data"]["pqc_mode"] == "required", "Unexpected mount mode")
            report["version"] = health["data"]["version"]
            progress("Three Enterprise Raft voters ready over TLS")
            yield nodes, token, share
        finally:
            for n in reversed(nodes):
                n.stop()


def sample(nodes):
    selector = "-g" if sys.platform == "darwin" else "--sid"
    pids = {str(n.process.pid) for n in nodes}
    raw = subprocess.check_output(["ps", selector, ",".join(sorted(pids)), "-o", "pid=,pgid=,rss=,comm="],
                                  env={"PATH": os.defpath}, stderr=subprocess.DEVNULL, timeout=4)
    servers = plugins = 0
    for line in raw.decode().splitlines():
        pid, group, rss, name = line.split(None, 3)
        if group in pids:
            if pid in pids:
                servers += int(rss)
            elif Path(name).name.startswith(PLUGIN[:15]):
                plugins += int(rss)
    check(servers and plugins, "Missing samples")
    return {"vault_total_kib": servers, "plugin_total_kib": plugins}


def fixtures(node):
    message = base64.b64encode(os.urandom(1024)).decode()
    plain = dict(format="binary", plaintext=message)
    sign = dict(format="binary", input=message)
    def result(path, payload, field):
        return node.plugin(path, payload)[field]
    name = key(0)
    node.plugin("keyrings/multi", {"recipients": [key(i) for i in range(8)]})
    node.plugin("keyrings/team", {"recipients": name, "signers": name, "decryptors": name})
    node.plugin("roles/ops", {"keyring": "team", "signing_key": name, "decryption_key": name})
    pin = node.plugin("keys/" + name)["fingerprint"]
    dec = dict(format="binary", ciphertext=result("encrypt/" + name, plain, "ciphertext"))
    signed = dict(format="binary", ciphertext=result("sign-encrypt/ops", plain, "ciphertext"))
    verify = dict(sign, signature=result("sign/" + name, sign, "signature"))
    tasks = [
        ("encrypt/" + name, plain, lambda d: d["ciphertext"]),
        ("decrypt/" + name, dec, lambda d: d["plaintext"] == message),
        ("sign/" + name, sign, lambda d: d["signature"]),
        ("verify/" + name, verify, lambda d: d["valid"] and d["signer"] == pin),
        ("sign-encrypt/ops", plain, lambda d: d["ciphertext"]),
        ("decrypt-verify/ops", signed, lambda d: d["verified"] and d["signer"] == pin and d["plaintext"] == message),
        ("encrypt-keyring/multi", plain, lambda d: d["ciphertext"]),
        ("keys/" + name, None, lambda d: d["fingerprint"] == pin and d["state"] == "active"),
    ]
    def validate(n):
        for path, payload, test in tasks:
            data = n.plugin(path, payload)
            check(test(data), "Failed fixture")
            if "ciphertext" in data:
                dest = "decrypt-verify/ops" if path.startswith("sign-") else "decrypt/" + name
                check(result(dest, dict(format="binary", ciphertext=data["ciphertext"]), "plaintext") == message, "Round trip")
            if "signature" in data:
                check(result("verify/" + name, dict(sign, signature=data["signature"]), "valid"), "Signature check")
    return [(path, json.dumps(body).encode() if body else None, test) for path, body, test in tasks], validate


def scan(node, count):
    cursor, seen = "", 0
    while True:
        page = node.plugin("inventory" + ("?after=" + cursor if cursor else ""))
        for item in page["keys"]:
            check(item["name"] == key(seen), "Unexpected inventory order")
            seen += 1
        after = page["next"]
        if not after:
            return seen == count
        check(after > cursor, "Stalled cursor")
        cursor = after


def exercise(nodes, token, tasks, clients, duration, count, background, failover):
    start_gate = threading.Barrier(clients + 1, timeout=20)
    state = {}
    def worker(i):
        node = nodes[i % 3]
        headers = {"X-Vault-Token": token, "Content-Type": "application/json"}
        conn = node.connect()
        samples, errors = [], Counter()
        try:
            conn.connect()
            start_gate.wait()
            seq = i
            while clock() < state["end"]:
                path, payload, test = tasks[seq % len(tasks)]
                seq += 1
                begin = clock()
                try:
                    conn.request("POST" if payload else "GET", "/v1/pgp/" + path, payload, headers)
                    response = conn.getresponse()
                    body = response.read()
                    check(response.status == 200, "HTTP " + str(response.status))
                    check(test(json.loads(body)["data"]), "Invalid result")
                    samples.append((path.split("/")[0], clock()-begin, int((clock()-state["start"])/10)))
                except Exception as exc:
                    errors[classify(exc)] += 1
                    conn.close()
                    time.sleep(0.05)
        finally:
            conn.close()
        return samples, errors

    history, admin, shifts = [], defaultdict(list), []
    with ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, i) for i in range(clients)]
        start = state["start"] = clock()
        state["end"] = start + duration
        start_gate.wait()
        active = leader(nodes)
        tick = 0
        while clock() < state["end"]:
            elapsed = clock()-start
            if failover and not shifts and elapsed >= duration/2:
                before = clock()
                active.api("sys/step-down", {})
                active = leader([n for n in nodes if n != active])
                wait("new leader ready", lambda: active.api("pgp/health", transient=True))
                shifts.append(round(clock()-before, 3))
            history.append(dict(seconds=round(elapsed, 2), **sample(nodes)))
            if background:
                begin = clock()
                out = active.plugin("keys/" + key(0) + "/config", {"rotation_period": 86400 if tick % 2 else 0})
                check(out["rotation_period"] == (86400 if tick % 2 else 0), "Config mismatch")
                admin["config"].append(clock()-begin)
                if tick % 2 == 0:
                    begin = clock()
                    check(scan(active, count), "Inventory mismatch")
                    admin["inventory"].append(clock()-begin)
                if tick % 6 == 5:
                    begin = clock()
                    rotating = (tick // 6) % 8 if count > 500 else 1 + (tick // 6) % 7
                    active.plugin("keys/" + key(rotating) + "/rotate", {})
                    admin["rotate"].append(clock()-begin)
            tick += 1
            time.sleep(max(0, min(5, state["end"]-clock())))
        results = [f.result() for f in futures]
        seconds = clock()-start
    by_op, by_node, windows, errors = defaultdict(list), defaultdict(list), defaultdict(list), Counter()
    for i, (samples, failed) in enumerate(results):
        errors.update(failed)
        for op, value, window in samples:
            by_op[op].append(value)
            by_node[nodes[i % 3].directory.name].append(value)
            windows[window].append(value)
    def summary(groups):
        return {k: metrics(v, Counter(), seconds) for k, v in sorted(groups.items())}
    row = metrics([v for values in by_op.values() for v in values], errors, seconds)
    row.update(keys=count, clients=clients, duration=duration, by_operation=summary(by_op), by_node=summary(by_node),
               background=summary(admin), rss=history, leadership_change_seconds=shifts,
               windows=[dict(start_second=k*10, successes=len(v), p95_ms=metrics(v, Counter(), 10)["p95_ms"])
                        for k, v in sorted(windows.items())])
    progress(f'{clients} clients: {row["successes"]} successes, {row["errors"]} errors, {row["p95_ms"]} ms p95')
    return row


def run(report):
    count, seconds = int(os.getenv("HA_KEYS", "500")), int(os.getenv("HA_SECONDS", "120"))
    profile = os.getenv("HA_PROFILE", "pqc-hybrid")
    grow = int(os.getenv("HA_GROW", str(count)))
    soak = int(os.getenv("HA_SOAK", "300"))
    check(count <= grow <= 5000 and 10 <= soak <= 1800, "Invalid scale bounds")
    change = os.getenv("HA_STEPDOWN") == "1"
    check(8 <= count <= 5000 and 10 <= seconds <= 1800, "Invalid load bounds")
    check(profile in ("pqc-hybrid", "pqc-high"), "Invalid profile")
    report.update(keys=count, profile=profile, setup=[], phases=[])
    with cluster(report) as (nodes, token, _):
        if diagnostics:
            for n in nodes:
                n.diagnostics = True
        first = nodes[0]
        offset = 0
        def provision(i):
            return first.plugin("keys/" + key(offset+i), {"profile": profile})["generation"] == 1
        created = measure(report["setup"], "generate", provision, count, 8)
        check(not created["errors"], "Generation failure")
        progress(f"Provisioned {count} keys")
        tasks, validate = fixtures(first)
        for n in nodes:
            validate(n)
        check(scan(first, count), "Inventory failure")
        plan = [(count, 8, 10, False, False), (count, 32, 10, False, False), (count, 24, seconds, True, False)]
        if grow > count:
            plan += [(grow, 64, 20, False, False), (grow, 24, soak, True, False)]
        if change:
            plan += [(grow, 24, 40, False, True)]
        for size, c, duration, background, shift in plan:
            if size > count:
                offset = count
                created = measure(report["setup"], "generate", provision, size-count, min(8, size-count))
                check(not created["errors"], "Growth failure")
                count = size
                report["final_keys"] = count
                check(scan(first, count), "Inventory after growth")
                progress(f"Expanded to {count} keys")
            row = exercise(nodes, token, tasks, c, duration, count, background, shift)
            report["phases"].append(row)
            if shift:
                check(set(row["error_types"]) <= {"http_503", "http_307", "http_500", "RemoteDisconnected",
                                                "ConnectionResetError", "BrokenPipeError"}, "Transition errors")
            else:
                check(not row["errors"], "Unexpected load error")
            check(row["successes"] > 0 and len(row["by_node"]) == 3, "Incomplete traffic")
        for n in nodes:
            validate(n)
        active = leader(nodes)
        check(scan(active, count), "Lost records")
        target = active.api("sys/leader")["raft_committed_index"]
        wait("Raft convergence", lambda: all(n.api("sys/leader")["raft_applied_index"] >= target for n in nodes))
        report["caught_up"] = True
        report["ok"] = True


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    os.umask(0o077)
    report = {"started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "ok": False}
    try:
        run(report)
    except (Exception, KeyboardInterrupt) as exc:
        report["failure"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        progress(report["failure"])
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(int(not report["ok"]))
