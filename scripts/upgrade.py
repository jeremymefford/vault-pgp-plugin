#!/usr/bin/env python3
"""Exercise a real v0.2, v0.3 or v0.4 to v0.5 plugin upgrade on disposable Raft storage."""
import base64
import hashlib
import os
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import performance
from raft_test import Failure, PLUGIN, SOURCE, check


def main():
    os.umask(0o077)
    baseline = Path(os.getenv("VAULT_PGP_BASELINE", ""))
    check(baseline.is_absolute() and baseline.is_file(), "Provide the old binary")
    performance.SOURCE = baseline
    report = {"system": {}}
    with performance.server(report) as node:
        prior = report["plugin_version"]
        check(prior in ("v0.2.0-dev", "v0.3.0-dev", "v0.4.0-dev"), "Wrong starting version")
        api = node.plugin
        msg = base64.b64encode(os.urandom(128)).decode()
        if prior != "v0.2.0-dev":
            api("config", {"pqc_mode": "permissive"})
            if prior == "v0.4.0-dev":
                api("config/crypto-policy", {"recovery_only_profiles": ["legacy-rsa"]})
            api("keys/old", {"profile": "gnupg"})
            classic = api("encrypt/old", {"plaintext": msg})["ciphertext"]
            api("keyrings/old", {"recipients": "old"})
            if prior == "v0.4.0-dev":
                api("config/crypto-policy", {"recovery_only_profiles": ["gnupg", "legacy-rsa"]})
        first = api("keys/test", {"profile": "pqc-high", "rotation_period": "180d"})
        old = api("encrypt/test", {"plaintext": msg})["ciphertext"]
        api("keys/test/rotate-primary", {"profile": "pqc-high"})
        second = api("keys/test")
        latest = api("encrypt/test", {"plaintext": msg})["ciphertext"]
        api("keyrings/group", {"recipients": "test", "signers": "test"})
        api("roles/bound", {"signing_key": "test", "decryption_key": "test", "keyring": "group"})
        mail = api("sign-encrypt/bound", {"plaintext": msg})["ciphertext"]
        # A new filename avoids modifying the executable of a running process.
        target = node.directory.parent / "plugins" / (PLUGIN + "-next")
        shutil.copy(SOURCE, target)
        node.api("sys/plugins/catalog/secret/pgp", {"sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                                   "command": target.name, "version": "v0.5.0-dev"})
        node.api("sys/mounts/pgp/tune", {"plugin_version": "v0.5.0-dev"})
        node.api("sys/plugins/reload/secret/pgp", {})
        check(api("health")["version"] == "v0.5.0-dev", "Upgrade not loaded")
        if prior != "v0.2.0-dev":
            check(api("config/crypto-policy")["recovery_only_profiles"] == ["gnupg", "legacy-rsa"],
                  "Missing inherited guard")
            for path, body in (("keys/old/rotate", {}), ("keys/more", {"profile": "gnupg"}),
                               ("encrypt-keyring/old", {"plaintext": msg}), ("encrypt/old", {"plaintext": msg})):
                try:
                    api(path, body)
                except Failure as exc:
                    check(str(exc).endswith("HTTP 400"), "Unexpected refusal")
                else:
                    raise Failure("Old profile permitted new use")
            check(api("decrypt/old", {"ciphertext": classic})["plaintext"] == msg, "Legacy decryption lost")
            print("Inherited recovery-only profiles passed")
        for stage in ("compatibility", "migration", "replay"):
            if stage != "compatibility":
                result = api("maintenance/rebuild", {"limit": 10})
                check(result["migrated"] == int(stage == "migration" and prior == "v0.2.0-dev"), "Migration count")
                matches = api("fingerprints/" + second["fingerprint"])["matches"]
                check(len(matches) == 1 and matches[0]["name"] == "test", "Index rebuild")
            current = api("keys/test")
            check(all(current[k] == second[k] for k in ("revision", "generation", "fingerprint",
                  "next_rotation", "rotation_period", "exportable")), "Metadata changed")
            check(api("decrypt/test", {"ciphertext": latest})["plaintext"] == msg, "New data lost")
            check(api("recover/test", {"ciphertext": old, "generation": 1,
                  "expected_fingerprint": first["fingerprint"]})["plaintext"] == msg, "History lost")
            check(api("decrypt-verify/bound", {"ciphertext": mail})["plaintext"] == msg, "Role lost")
            print(stage + " passed")
        api("keys/test/rotate", {})
        check(api("decrypt/test", {"ciphertext": latest})["plaintext"] == msg, "Rotation failed")
        print("Post-upgrade rotation passed")


if __name__ == "__main__":
    main()
