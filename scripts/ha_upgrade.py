#!/usr/bin/env python3
"""Offline staging, version pinning and rolling restart in a disposable TLS Raft cluster."""
import base64
import hashlib
import os
from pathlib import Path
import shutil
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cluster_load import cluster
from raft_test import Failure, PLUGIN, SOURCE, check, leader, wait


def run():
    old = Path(os.environ["VAULT_PGP_BASELINE"])
    check(old.is_absolute() and old.is_file(), "Provide the old binary")
    report = {}
    with cluster(report, old) as (nodes, _, share):
        check(report["version"] in ("v0.3.0-dev", "v0.4.0-dev"), "Expected a v0.3 or v0.4 baseline")
        active = leader(nodes)
        active.plugin("config", {"pqc_mode": "permissive"})
        if report["version"] == "v0.4.0-dev":
            active.plugin("config/crypto-policy", {"recovery_only_profiles": ["legacy-rsa"]})
        active.plugin("keys/legacy", {"profile": "gnupg"})
        active.plugin("keys/service", {"profile": "pqc-high"})
        active.plugin("keyrings/team", {"recipients": "service", "signers": "service"})
        active.plugin("roles/ops", {"keyring": "team", "signing_key": "service", "decryption_key": "service"})
        text = base64.b64encode(os.urandom(128)).decode()
        historic = active.plugin("encrypt/legacy", {"plaintext": text})["ciphertext"]
        if report["version"] == "v0.4.0-dev":
            active.plugin("config/crypto-policy", {"recovery_only_profiles": ["gnupg", "legacy-rsa"]})
        signed = active.plugin("sign-encrypt/ops", {"plaintext": text})["ciphertext"]
        # The lab uses a common, operator-owned plugin directory across all voters.
        binary = active.directory.parent / "plugins" / (PLUGIN + "-next")
        shutil.copy(SOURCE, binary)
        version = "v0.5.0-dev"
        active.api("sys/plugins/catalog/secret/pgp", {"command": binary.name, "version": version,
                   "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()})
        active.api("sys/mounts/pgp/tune", {"plugin_version": version})
        active.api("sys/plugins/reload/secret/pgp", {})

        def verify(n):
            health = wait("plugin readiness", lambda: n.api("pgp/health", transient=True))
            check(health["data"]["version"] == version, "Stale plugin version")
            check(n.plugin("keys/legacy")["recovery_only"], "Inherited policy missing")
            try:
                n.plugin("encrypt/legacy", {"plaintext": text})
            except Failure as exc:
                check(str(exc).endswith("HTTP 400"), "Unexpected legacy status")
            else:
                raise Failure("Restricted profile encrypted")
            check(n.plugin("decrypt/legacy", {"ciphertext": historic})["plaintext"] == text, "Legacy loss")
            verified = n.plugin("decrypt-verify/ops", {"ciphertext": signed})
            check(verified["verified"] and verified["plaintext"] == text, "Role failure")

        def converged(n):
            peers = n.api("sys/storage/raft/configuration")["data"]["config"]["servers"]
            index = n.api("sys/leader")["raft_committed_index"]
            check(sum(p["voter"] for p in peers) == 3, "Voter loss")
            wait("Raft convergence", lambda: all(x.api("sys/leader")["raft_applied_index"] >= index for x in nodes))

        for node in nodes:
            verify(node)
        print("Versioned upgrade, inherited restriction and existing role passed", flush=True)
        for node in [n for n in nodes if n is not active] + [active]:
            node.stop()
            primary = leader([n for n in nodes if n is not node])
            verify(primary)
            node.start()
            node.unseal(share)
            verify(node)
            converged(primary)
            print("Restarted", node.directory.name, "and checked convergence", flush=True)
        check(leader(nodes) is not active, "Expected a new leader")
        leader(nodes).plugin("keys/service/rotate", {"revision": 1})
        for node in nodes:
            verify(node)
            check(node.plugin("keys/service")["generation"] == 2, "Stale generation")
        print("Post-election role, restricted decrypt and rotation passed", flush=True)


if __name__ == "__main__":
    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    os.umask(0o077)
    try:
        run()
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit(str(exc) if isinstance(exc, Failure) else type(exc).__name__)
