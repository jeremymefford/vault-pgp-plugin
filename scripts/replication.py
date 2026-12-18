#!/usr/bin/env python3
"""Enterprise replication drill on fresh, disposable loopback servers only."""
import base64
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from raft_test import Node, SOURCE, PLUGIN, Failure, check, leader, wait


def initialize(node):
    node.start()
    response = node.api("sys/init", {"secret_shares": 1, "secret_threshold": 1})
    node.token = response["root_token"]
    share = response["keys_base64"][0]
    node.unseal(share)
    leader([node])
    return share


def promote(primary, secondary, share, original, rotated, message):
    # Only this invocation's disposable cluster exists here. The original
    # single test share, bootstrap token and DR operation token stay in memory.
    secondary.token = primary.token
    prefix = "sys/replication/dr/secondary/"
    attempt = secondary.api(prefix + "generate-operation-token/attempt", {})
    result = secondary.api(prefix + "generate-operation-token/update",
                           {"nonce": attempt["nonce"], "key": share})
    check(result.get("complete"), "DR authorization incomplete")
    # Vault's generated OTP response format. Do not put values in process arguments.
    otp = attempt["otp"].encode()
    encoded = result["encoded_token"]
    wrapped = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
    check(len(wrapped) == len(otp), "Incompatible DR token format")
    operation = bytes(x ^ y for x, y in zip(wrapped, otp)).decode()
    primary.stop()
    check(primary.process is None, "Old primary still running")
    secondary.api(prefix + "promote", {"dr_operation_token": operation})
    def active():
        if secondary.api("sys/seal-status", token=False)["sealed"]:
            secondary.unseal(share)
        status = secondary.api("sys/replication/dr/status", token=False, transient=True) or {}
        return status.get("data", {}).get("mode") == "primary" and secondary.active()
    wait("DR promotion", active, timeout=90)
    wait("promoted plugin", lambda: secondary.api("pgp/keys/example", transient=True))
    for ct in (original, rotated):
        check(secondary.plugin("decrypt/example", {"ciphertext": ct})["plaintext"] == message,
              "Promoted primary lost history")
    updated = secondary.plugin("keys/example/rotate", {"revision": 2})
    check(updated["generation"] == 3, "Promoted primary could not rotate")
    fresh = secondary.plugin("encrypt/example", {"plaintext": message})
    check(secondary.plugin("decrypt/example", {"ciphertext": fresh["ciphertext"]})["plaintext"] == message,
          "Promoted primary round trip failed")
    print("DR promotion, both prior generations, fresh rotation and round trip passed", flush=True)


def drill(mode):
    check(mode in ("performance", "dr"), "Expected performance or dr")
    vault = Path(os.environ["VAULT_BIN"])
    license_path = Path(os.environ["VAULT_LICENSE_PATH"])
    check(vault.is_absolute() and vault.is_file(), "Provide VAULT_BIN")
    check(license_path.is_absolute() and license_path.is_file(), "Provide VAULT_LICENSE_PATH")
    with tempfile.TemporaryDirectory(prefix="vpgp-repl-") as tmp:
        root = Path(tmp).resolve()
        env = {"HOME": tmp, "TMPDIR": tmp, "PATH": os.defpath}
        check(b"+ent" in subprocess.check_output([vault, "version"], env=env), "Enterprise required")
        env["VAULT_LICENSE_PATH"] = str(license_path)
        (root / "plugins").mkdir()
        plugin = root / "plugins" / PLUGIN
        shutil.copy(SOURCE, plugin)
        a, b = [Node(root, i, vault, env) for i in (1, 2)]
        prefix = "sys/replication/" + mode + "/"
        try:
            share = initialize(a)
            initialize(b)
            a.api("sys/plugins/catalog/secret/pgp", {"command": PLUGIN, "sha256": hashlib.sha256(plugin.read_bytes()).hexdigest()})
            a.api("sys/mounts/pgp", {"type":"pgp"})
            a.plugin("keys/example", {"profile":"pqc-hybrid"})
            message = base64.b64encode(os.urandom(64)).decode()
            original = a.plugin("encrypt/example", {"plaintext":message})["ciphertext"]
            if mode == "performance":
                # Credentials exist only on these disposable servers and in RAM.
                password = secrets.token_hex(32)
                a.api("sys/auth/userpass", {"type":"userpass"})
                a.api("sys/policies/acl/reader", {"policy":'path "pgp/decrypt/example" { capabilities = ["update"] }'})
                a.api("auth/userpass/users/test", {"password":password, "token_policies":["reader"], "token_ttl":"5m"})
            a.api(prefix + "primary/enable", {})
            def status(node):
                return (node.api(prefix+"status", token=False, transient=True) or {}).get("data", {})
            wait("primary activation", lambda: status(a).get("mode") == "primary")
            activation = a.api(prefix + "primary/secondary-token", {"id":"test", "ttl":"5m"})
            # The target is allocated, initialized and owned by this invocation.
            b.api(prefix + "secondary/enable", {"token":activation["wrap_info"]["token"], "primary_api_addr":a.address})
            b.token = None
            def ready():
                if b.api("sys/seal-status", token=False)["sealed"]:
                    b.unseal(share)
                return status(b).get("state")=="stream-wals"
            wait("secondary streaming", ready, timeout=90)
            print(mode, "streaming", flush=True)
            def synchronized():
                current = status(a)
                target = current["last_wal"]
                wait("WAL replication", lambda: int(status(b).get("last_remote_wal",-1))>=int(target))
            synchronized()
            a.plugin("keys/example/rotate", {"revision":1})
            rotated = a.plugin("encrypt/example", {"plaintext":message})["ciphertext"]
            synchronized()
            print(mode, "post-rotation WAL synchronized", flush=True)
            if mode == "dr":
                promote(a, b, share, original, rotated, message)
            if mode == "performance":
                b.token = b.api("auth/userpass/login/test", {"password":password}, token=False)["auth"]["client_token"]
                for ct in (original, rotated):
                    check(b.plugin("decrypt/example", {"ciphertext":ct})["plaintext"]==message, "Secondary request failed")
                print("Performance secondary served old and rotated data", flush=True)
        finally:
            b.stop()
            a.stop()


if __name__=="__main__":
    os.umask(0o077)
    failed = False
    modes = (sys.argv[1],) if len(sys.argv) == 2 else ("performance", "dr")
    for mode in modes:
        try:
            drill(mode)
        except Failure as exc:
            print(str(exc), flush=True)
            failed = True
        except Exception as exc:
            print("Replication drill failed: "+type(exc).__name__, flush=True)
            failed = True
    sys.exit(int(failed))
