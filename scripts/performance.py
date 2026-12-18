#!/usr/bin/env python3
"""Loopback Vault Enterprise benchmark. See docs/benchmark-method.md."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from raft_test import Failure, Node, PLUGIN, SOURCE, check, leader


def options():
    def numbers(field, default, limit):
        values = sorted(set(int(s) for s in os.getenv("VPGP_" + field, default).split(",")))
        check(1 <= values[0] <= values[-1] <= limit, "Invalid benchmark setting")
        return values

    profile = os.getenv("VPGP_PROFILE", "pqc-hybrid")
    check(profile in ("pqc-hybrid", "pqc-high"), "Invalid profile")
    return dict(profile=profile, writers=numbers("WRITERS","1",16)[0], audit=os.getenv("VPGP_AUDIT")=="1", keys=numbers("KEYS", "1,10,100,500", 2000),
                concurrency=numbers("CONCURRENCY", "1,4,16", 64),
                requests=numbers("REQUESTS", "32", 10000)[0],
                large_requests=numbers("LARGE_REQUESTS", "3", 100)[0])


@contextmanager
def server(report):
    vault = Path(os.getenv("VAULT_BIN", ""))
    license_path = Path(os.getenv("VAULT_LICENSE_PATH", ""))
    check(vault.is_absolute() and vault.is_file() and os.access(vault, os.X_OK), "Set VAULT_BIN")
    check(license_path.is_absolute() and license_path.is_file(), "Set VAULT_LICENSE_PATH")
    check(SOURCE.is_file() and os.access(SOURCE, os.X_OK), "Build plugin first")
    with tempfile.TemporaryDirectory(prefix="vpgp-perf-") as tmp:
        root = Path(tmp).resolve()
        env = {"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath}
        version = subprocess.check_output([vault, "version"], env=env, stderr=subprocess.DEVNULL)
        match = re.search(rb"v[0-9.]+\+ent[\w.-]*", version)
        check(match, "Enterprise Vault required")
        report["system"]["vault"] = match.group().decode()
        directory = root / "plugins"
        directory.mkdir()
        binary = directory / PLUGIN
        shutil.copy(SOURCE, binary)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        report["plugin_sha256"] = digest
        env["VAULT_LICENSE_PATH"] = str(license_path)
        node = Node(root, 1, vault, env)
        try:
            node.start()
            init = node.api("sys/init", {"secret_shares": 1, "secret_threshold": 1})
            node.token = init["root_token"]
            node.unseal(init["keys_base64"][0])
            leader([node])
            node.api("sys/plugins/catalog/secret/pgp", {"sha256": digest, "command": PLUGIN})
            node.api("sys/mounts/pgp", {"type": "pgp"})
            if report.get("options", {}).get("audit"):
                node.api("sys/audit/bench", {"type":"file", "options":{"file_path":str(root / "audit.json")}})
            health = node.plugin("health")
            check(health["pqc_mode"] == "required", "Unexpected policy")
            report["plugin_version"] = health["version"]
            yield node
        finally:
            node.stop()


class Memory:
    """Sample only the dedicated session launched by Node.start."""
    def __init__(self, node):
        self.pid = node.process.pid
        self.shutdown = threading.Event()
        self.worker = threading.Thread(target=self.monitor, daemon=True)
        self.peak = Counter()
        self.samples = 0
        self.errors = 0

    def sample(self):
        selector = "-g" if sys.platform == "darwin" else "--sid"
        raw = subprocess.check_output(
            ["ps", selector, str(self.pid), "-o", "pid=,pgid=,rss=,comm="],
            env={"PATH": os.defpath}, stderr=subprocess.DEVNULL, timeout=3)
        server_rss = plugin_rss = total = 0
        for line in raw.decode().splitlines():
            pid, group, rss, name = line.split(None, 3)
            if int(group) != self.pid:
                continue
            total += int(rss)
            if int(pid) == self.pid:
                server_rss += int(rss)
            elif Path(name).name.startswith(PLUGIN[:15]):
                plugin_rss += int(rss)
        check(server_rss and plugin_rss, "Server or plugin RSS unavailable")
        sample = dict(server=server_rss, plugin=plugin_rss, group=total)
        self.peak |= Counter(sample)
        self.samples += 1
        return sample

    def monitor(self):
        while not self.shutdown.wait(0.25):
            try:
                self.sample()
            except Exception:
                self.errors += 1

    def __enter__(self):
        self.baseline = self.sample()
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.shutdown.set()
        self.worker.join()

    def summary(self):
        final = self.sample()
        return dict(baseline=self.baseline, peak=dict(self.peak), final=final,
                    samples=self.samples, sampling_errors=self.errors)


def classify(exc):
    if isinstance(exc, Failure):
        found = re.search(r"HTTP (\d{3})$", str(exc))
        if found:
            return "http_" + found[1]
        return "check_failed"
    return type(exc).__name__


def metrics(durations, errors, seconds):
    ordered = sorted(durations)
    result = dict(requests=len(ordered) + sum(errors.values()), successes=len(ordered),
                  errors=sum(errors.values()), error_types=dict(errors),
                  seconds=round(seconds, 6), requests_per_second=round(len(ordered) / seconds, 3))
    for p in (50, 95, 99):
        value = ordered[math.ceil(len(ordered) * p / 100) - 1] if ordered else None
        result[f"p{p}_ms"] = round(value * 1000, 3) if value is not None else None
    return result


def measure(rows, name, fn, count, concurrency=1, **details):
    count = max(count, concurrency)
    ready = threading.Barrier(concurrency + 1, timeout=20)

    def worker(index):
        times = []
        errors = Counter()
        ready.wait()
        for i in range(index, count, concurrency):
            start = time.perf_counter()
            try:
                check(fn(i), "Unexpected result")
                times.append(time.perf_counter() - start)
            except Exception as exc:
                errors[classify(exc)] += 1
        return times, errors

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker, i) for i in range(concurrency)]
        start = time.perf_counter()
        ready.wait()
        samples = [f.result() for f in futures]
        elapsed = time.perf_counter() - start
    times = [t for batch, _ in samples for t in batch]
    errors = sum((err for _, err in samples), Counter())
    row = dict(operation=name, concurrency=concurrency, **details, **metrics(times, errors, elapsed))
    rows.append(row)
    return row


def payload(field, encoded):
    size = 512 * 1024
    if len(encoded) <= size:
        return {field: encoded, "format": "binary"}
    return {field + "_parts": [encoded[i:i+size] for i in range(0, len(encoded), size)],
            "format": "binary"}


def key(index):
    return f"key{index:04d}"


def inventory(api, rows, opts):
    current = 0
    for target in sorted(set(opts["keys"] + [max(32, max(opts["keys"]))])):
        def generate(i):
            return api("keys/" + key(current+i), {"profile": opts["profile"]})["generation"] == 1

        created = measure(rows, "generate", generate, target-current, min(opts["writers"],target-current), total_keys=target)
        check(not created["errors"], "Key provisioning failed")
        current = target
        if target in opts["keys"]:
            def scan(_):
                cursor = ""
                seen = 0
                while True:
                    page = api("inventory" + ("?after=" + cursor if cursor else ""))
                    seen += len(page["keys"])
                    next_cursor = page.get("next")
                    if not next_cursor:
                        return seen == target
                    check(next_cursor > cursor, "Inventory failed to advance")
                    cursor = next_cursor

            measure(rows, "inventory", scan,
                    opts["large_requests"], total_keys=target)
            measure(rows, "lookup", lambda i: api("keys/" + key(i % target))["state"] == "active",
                    opts["requests"], total_keys=target)


def crypto(api, rows, opts):
    name = key(0)
    for size in (1024, 1 << 20, 4 << 20):
        text = base64.b64encode(os.urandom(size)).decode()
        encrypt = payload("plaintext", text)
        decrypt = payload("ciphertext", api("encrypt/" + name, encrypt)["ciphertext"])
        check(api("decrypt/" + name, decrypt)["plaintext"] == text, "Round trip failed")
        operations = {
            "encrypt": lambda _: api("encrypt/" + name, encrypt)["ciphertext"],
            "decrypt": lambda _: api("decrypt/" + name, decrypt)["plaintext"] == text,
        }
        if size == 1024:
            sign = payload("input", text)
            verify = dict(sign, signature=api("sign/" + name, sign)["signature"])
            operations.update(sign=lambda _: api("sign/" + name, sign)["signature"],
                              verify=lambda _: api("verify/" + name, verify)["valid"])
        for parallel in opts["concurrency"] if size == 1024 else [1]:
            for op, fn in operations.items():
                measure(rows, op, fn, opts["requests"] if size == 1024 else opts["large_requests"],
                        parallel, bytes=size)
        if size == 1024:
            for count in (1, 8, 32):
                api("keyrings/bench", {"recipients": [key(i) for i in range(count)]})
                test = api("encrypt-keyring/bench", encrypt)
                recovered = api("decrypt/" + key(count-1), payload("ciphertext", test["ciphertext"]))
                check(recovered["plaintext"] == text, "Recipient check failed")
                measure(rows, "encrypt-keyring", lambda _: api("encrypt-keyring/bench", encrypt)["ciphertext"],
                        opts["requests"], recipients=count, bytes=size)
    return text


def rotation(api, rows, opts, report):
    name = key(0)
    path = "keys/" + name
    text = base64.b64encode(os.urandom(1024)).decode()
    enc = payload("plaintext", text)
    dec = payload("ciphertext", api("encrypt/" + name, enc)["ciphertext"])
    before = api(path)
    generation = before["generation"]
    report["rotation"] = history = {"generations": []}
    while generation <= 64:
        status = api(path + "/pqc-status")
        check(status["generation"] == generation, "Unexpected generation")
        history["generations"].append({k: status[k] for k in (
            "generation", "record_bytes", "private_bytes", "public_bytes", "near_storage_limit")})
        row = measure(rows, "rotate", lambda _: api(path + "/rotate", {})["generation"] == generation+1,
                      1, from_generation=generation)
        if row["errors"]:
            check(row["error_types"] == {"http_400": 1} and status["near_storage_limit"],
                  "Unexpected rotation error")
            check(api(path)["generation"] == generation, "Refusal changed generation")
            row["expected_refusal"] = True
            history["first_refused_generation"] = generation + 1
            break
        generation += 1
    else:
        raise Failure("No rotation refusal within safety cap")
    measure(rows, "decrypt-old-subkey", lambda _: api("decrypt/" + name, dec)["plaintext"] == text,
            opts["requests"], generation=generation)
    new = api(path + "/rotate-primary", {"profile": opts["profile"]})
    check(new["fingerprint"] != before["fingerprint"], "Primary unchanged")
    recovery = dict(dec, generation=before["generation"], expected_fingerprint=before["fingerprint"])
    measure(rows, "recover", lambda _: api("recover/" + name, recovery)["plaintext"] == text,
            opts["requests"], generation=generation+1)


def mixed(api, rows, opts):
    name = key(1)
    text = base64.b64encode(os.urandom(1024)).decode()
    enc = payload("plaintext", text)
    dec = payload("ciphertext", api("encrypt/" + name, enc)["ciphertext"])

    def request(i):
        if i % 8 == 0:
            return api("keys/" + name + "/config", {"rotation_period": 86400 if i % 16 else 0})["revision"]
        return api("decrypt/" + name, dec)["plaintext"] == text

    count = max(8, opts["requests"], max(opts["concurrency"]))
    measure(rows, "mixed", request, count, max(opts["concurrency"]), writes=(count+7)//8, bytes=1024)


def main(report):
    os.umask(0o077)
    opts = report["options"] = options()
    report["system"] = dict(os=platform.system(), kernel=platform.release(), arch=platform.machine(),
                            logical_cpus=os.cpu_count(), python=platform.python_version())
    rows = report["results"] = []
    with server(report) as node:
        with Memory(node) as memory:
            inventory(node.plugin, rows, opts)
            crypto(node.plugin, rows, opts)
            mixed(node.plugin, rows, opts)
            rotation(node.plugin, rows, opts, report)
        report["rss_kib"] = memory.summary()
    report["measured_requests"] = sum(r["requests"] for r in rows)
    report["unexpected_errors"] = sum(r["errors"] for r in rows if not r.get("expected_refusal"))
    return report["unexpected_errors"] == 0


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    report = {"started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    started = time.perf_counter()
    try:
        report["ok"] = main(report)
    except (Exception, KeyboardInterrupt) as exc:
        report["ok"] = False
        report["failure"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
    report["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    print(json.dumps(report, sort_keys=True))
    sys.exit(0 if report["ok"] else 1)
