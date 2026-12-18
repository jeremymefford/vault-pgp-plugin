#!/usr/bin/env python3
"""Disposable Vault Enterprise integrated-storage acceptance test.

Set VAULT_BIN and VAULT_LICENSE_PATH to absolute paths and build the plugin
first. All server state, including snapshots, is disposable. No external
Vault client configuration or token is used.
"""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
PLUGIN = "vault-plugin-secrets-pgp"
SOURCE = Path(__file__).resolve().parents[1] / "bin" / PLUGIN
SNAPSHOT = "sys/storage/raft/snapshot"


class Failure(Exception):
    """Only fixed diagnostics and status codes are safe for output."""


def check(ok, message):
    if not ok:
        raise Failure(message)


def wait(description, probe, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = probe()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise Failure("Timeout waiting for " + description)


def reserve():
    sock = socket.socket()
    sock.bind((HOST, 0))
    return sock


class Node:
    def __init__(self, root, number, vault, environment, tls=False):
        self.vault = vault
        self.environment = environment
        self.directory = root / ("node%d" % number)
        storage = self.directory / "data"
        storage.mkdir(parents=True, mode=0o700)
        self.reserved = [reserve(), reserve()]
        self.port, cluster_port = [s.getsockname()[1] for s in self.reserved]
        api = f"{HOST}:{self.port}"
        cluster = f"{HOST}:{cluster_port}"
        self.tls = ssl.create_default_context(cafile=str(root / "tls.pem")) if tls else None
        self.address = ("https://" if tls else "http://") + api
        config = {
            "api_addr": self.address,
            "cluster_addr": "https://" + cluster,
            "disable_mlock": True,
            "disable_update_check": True,
            "plugin_directory": str(root / "plugins"),
            "listener": {"tcp": {"address": api, "cluster_address": cluster, "tls_disable": True}},
            "storage": {"raft": {"path": str(storage), "node_id": self.directory.name}},
        }
        if tls:
            config["listener"]["tcp"].update(tls_disable=False, tls_cert_file=str(root / "tls.pem"),
                                              tls_key_file=str(root / "tls.key"))
        self.config = self.directory / "server.json"
        self.config.write_text(json.dumps(config))
        self.process = None
        self.token = None
        self.diagnostics = False

    def start(self):
        for sock in self.reserved:
            sock.close()
        # Diagnostics are opt-in and remain in this server's disposable directory.
        command = [self.vault, "server", "-config=" + str(self.config)]
        if self.diagnostics:
            command.append("-log-format=json")
        with open(self.directory / "server.log" if self.diagnostics else os.devnull, "ab") as log:
            self.process = subprocess.Popen(
                command, cwd=self.directory, env=self.environment, start_new_session=True,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            )
        wait("server startup", lambda: self.api("sys/seal-status",token=False))

    def stop(self):
        for sock in self.reserved:
            sock.close()
        proc = self.process
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            # Reap any plugin child that outlived this dedicated server group.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            self.process = None

    def connect(self):
        if self.tls:
            return http.client.HTTPSConnection(HOST, self.port, context=self.tls, timeout=60)
        return http.client.HTTPConnection(HOST, self.port, timeout=60)

    def api(self, path, payload=None, *, token=True, transient=False):
        check(self.process.poll() is None, "Vault server exited unexpectedly")
        headers = {}
        if token and self.token:
            headers["X-Vault-Token"] = self.token
        binary = isinstance(payload, bytes)
        if payload is not None:
            headers["Content-Type"] = "application/octet-stream" if binary else "application/json"
            if not binary:
                payload = json.dumps(payload).encode()
        # Direct loopback only. Never consult proxies or follow redirects.
        conn = self.connect()
        try:
            conn.request("GET" if payload is None else "POST", "/v1/" + path, payload, headers)
            response = conn.getresponse()
            body = response.read()
            if transient and response.status in (307, 429, 472, 473, 500, 503):
                return None
            if path.startswith("sys/replication/") and response.status >= 400:
                # Emit only a fixed category, never a response, credential or share.
                causes = [term for term in ("license", "feature", "entitlement", "permission denied",
                                             "not enabled", "unsupported path", "invalid token")
                          if term.encode() in body.lower()]
                raise Failure(f"{path} returned HTTP {response.status} ({', '.join(causes) or 'unknown cause'})")
            check(200 <= response.status < 300, f"{path} returned HTTP {response.status}")
            if path == SNAPSHOT and payload is None:
                return body
            return json.loads(body) if body else {}
        except (TimeoutError, socket.timeout):
            if transient:
                return None
            raise Failure("Request timeout for " + path) from None
        finally:
            conn.close()

    def unseal(self, share):
        self.api("sys/unseal", {"key": share}, token=False)
        wait("unseal", lambda: not self.api("sys/seal-status", token=False)["sealed"])

    def active(self):
        status = self.api("sys/leader", token=False, transient=True)
        return status and status.get("is_self")

    def plugin(self, path, payload=None):
        return self.api("pgp/" + path, payload)["data"]


def leader(nodes):
    return wait("active node", lambda: next((node for node in nodes if node.active()), None))


def interop(node, peer):
    # Only the Python controller communicates with Vault. The Rust process
    # gets an empty environment and receives no Vault token or license path.
    peer = Path(peer)
    check(peer.is_absolute() and peer.is_file(), "Provide an absolute RPGP_CHECK path")
    message = base64.b64encode(b"RFC 9980 exchange\n").decode()
    for profile in ("pqc-hybrid", "pqc-high"):
        local, remote = "go-" + profile, "rust-" + profile
        node.plugin("keys/" + local, {"name_real": "Go", "profile": profile})
        armor = node.plugin("export/public/" + local)["public_key"]
        public = base64.b64decode("".join(armor.split("\n\n", 1)[1].split("-----END")[0].split()), validate=True)
        sig = node.plugin("sign/" + local, {"input": message, "format": "binary"})
        with tempfile.TemporaryDirectory(prefix="vpgp-rust-") as tmp:
            path = Path(tmp)
            (path / "go.pub").write_bytes(public)
            (path / "go.sig").write_bytes(base64.b64decode(sig["signature"], validate=True))
            def encoded(name):
                return base64.b64encode((path / name).read_bytes()).decode()
            with subprocess.Popen([peer, profile], cwd=path, env={}, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                try:
                    check(select.select([child.stdout], [], [], 30)[0] and
                          child.stdout.readline() == b"ready\n", "Rust peer unavailable")
                    key = node.plugin("import/public/" + remote,
                                      {"public_key": encoded("rust.pub"), "format":"binary"})
                    check(key["profile"] == profile and key["state"] == "pending", "Rust profile mismatch")
                    node.plugin("keys/" + remote + "/approve", {"expected_fingerprint":key["fingerprint"]})
                    result = node.plugin("verify/" + remote,
                                         {"input":message,"signature":encoded("rust.sig"),"format":"binary"})
                    check(result["valid"] and result["signer"] == key["fingerprint"], "Rust signature failure")
                    result = node.plugin("decrypt/" + local, {"ciphertext":encoded("rust.pgp"),"format":"binary"})
                    check(result["plaintext"] == message, "Rust encryption failure")
                    outgoing = node.plugin("encrypt/" + remote, {"plaintext":message,"format":"binary"})
                    (path / "go.pgp").write_bytes(base64.b64decode(outgoing["ciphertext"], validate=True))
                    child.stdin.close()
                    check(child.wait(timeout=30) == 0, "Rust decryption failure")
                finally:
                    if child.poll() is None:
                        child.kill()
            print(profile + " live two-way Rust exchange passed", flush=True)


def exercise(nodes, digest):
    first = nodes[0]
    first.start()
    init = first.api("sys/init", {"secret_shares": 1, "secret_threshold": 1})
    share = init["keys_base64"][0]
    for node in nodes:
        node.token = init["root_token"]
    first.unseal(share)
    leader([first])
    first.api("sys/plugins/catalog/secret/pgp", {"sha256": digest, "command": PLUGIN})
    first.api("sys/mounts/pgp", {"type": "pgp"})
    check(first.plugin("health")["pqc_mode"] == "required", "Unexpected policy")
    original = first.plugin("keys/demo", {"name_real": "Raft acceptance"})
    message = base64.b64encode(os.urandom(64)).decode()

    def encrypt(node):
        return node.plugin("encrypt/demo", {"plaintext": message})["ciphertext"]

    def decrypt(node, ciphertext):
        result = node.plugin("decrypt/demo", {"ciphertext": ciphertext})
        check(result["plaintext"] == message, "Plaintext mismatch")

    ciphertext = encrypt(first)
    decrypt(first, ciphertext)
    first.stop()
    first.start()
    first.unseal(share)
    leader([first])
    decrypt(first, ciphertext)
    print("Restart and decryption passed", flush=True)

    snapshot = first.api(SNAPSHOT)
    check(snapshot, "Empty snapshot")
    check(first.plugin("keys/demo/rotate", {})["generation"] == 2, "Pre-restore rotation failed")
    first.api(SNAPSHOT, snapshot)

    def restored():
        if first.api("sys/seal-status", token=False)["sealed"]:
            first.unseal(share)
        if not first.active():
            return False
        response = first.api("pgp/keys/demo", transient=True)
        return response and response["data"]["generation"] == 1

    wait("restoration of generation 1", restored)
    check(first.plugin("keys/demo")["fingerprint"] == original["fingerprint"], "Restored identity mismatch")
    decrypt(first, ciphertext)
    print("Snapshot rollback and decryption passed", flush=True)

    for joining in nodes[1:]:
        joining.start()
        joined = joining.api("sys/storage/raft/join", {"leader_api_addr": first.address}, token=False)
        check(joined.get("joined"), "Raft join failed")
        joining.unseal(share)

    def voters():
        servers = first.api("sys/storage/raft/configuration")["data"]["config"]["servers"]
        return {s["node_id"] for s in servers if s["voter"]} == {n.directory.name for n in nodes}

    wait("three Raft voters", voters, timeout=90)
    print("Three voting nodes ready", flush=True)
    previous = leader(nodes)
    previous.stop()
    current = leader([node for node in nodes if node is not previous])
    decrypt(current, ciphertext)
    check(current.plugin("keys/demo/rotate", {})["generation"] == 2, "Post-failover rotation failed")
    decrypt(current, ciphertext)
    rotated = encrypt(current)
    decrypt(current, rotated)
    print("Leader loss, decryption and rotation passed", flush=True)

    previous.start()
    previous.unseal(share)
    # Exercise a standby's forwarded request after the old leader rejoins.
    wait("standby forwarding", lambda: previous.api("pgp/keys/demo", transient=True))
    decrypt(previous, rotated)
    current.plugin("keyrings/team", {"recipients":"demo","signers":"demo","decryptors":"demo"})
    current.plugin("roles/ops", {"keyring":"team","signing_key":"demo","decryption_key":"demo"})
    signed = current.plugin("sign-encrypt/ops", {"plaintext":message})["ciphertext"]
    # Stop the whole cluster. Start all processes before awaiting quorum.
    for node in nodes:
        node.stop()
    for node in nodes:
        node.start()
    for node in nodes:
        node.unseal(share)
    restarted = leader(nodes)
    check(restarted.plugin("keys/demo")["generation"] == 2, "Generation lost after restart")
    decrypt(restarted, ciphertext)
    decrypt(restarted, rotated)
    verified = restarted.plugin("decrypt-verify/ops", {"ciphertext":signed})
    check(verified["verified"] and verified["plaintext"] == message and
          verified["signer"] == original["fingerprint"], "Role verification failed")
    print("Standby forwarding, full cluster restart and signed role recovery passed", flush=True)
    if os.environ.get("RPGP_CHECK"):
        interop(restarted, os.environ["RPGP_CHECK"])


def main():
    os.umask(0o077)
    vault = Path(os.environ.get("VAULT_BIN", ""))
    license_path = Path(os.environ.get("VAULT_LICENSE_PATH", ""))
    check(vault.is_absolute() and vault.is_file() and os.access(vault, os.X_OK), "Set VAULT_BIN")
    check(license_path.is_absolute() and license_path.is_file(), "Set VAULT_LICENSE_PATH")
    check(SOURCE.is_file() and os.access(SOURCE, os.X_OK), "Build plugin first")
    with tempfile.TemporaryDirectory(prefix="vpgp-raft-") as tmp:
        root = Path(tmp).resolve()
        env = {"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath}
        version = subprocess.check_output([vault, "version"], env=env, stderr=subprocess.DEVNULL)
        check(b"+ent" in version, "Vault Enterprise required")
        env["VAULT_LICENSE_PATH"] = str(license_path)
        plugins = root / "plugins"
        plugins.mkdir()
        binary = plugins / PLUGIN
        shutil.copy(SOURCE, binary)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        nodes = [Node(root, index, vault, env) for index in range(1, 4)]
        try:
            exercise(nodes, digest)
        finally:
            for node in reversed(nodes):
                node.stop()


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except Failure as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        sys.exit("Interrupted")
    except Exception as exc:
        sys.exit("Raft test failed: " + type(exc).__name__)
