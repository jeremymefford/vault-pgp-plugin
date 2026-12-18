#!/usr/bin/env python3
"""Build deterministic Vault OpenPGP tarballs or verify a local release set."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("linux_amd64", "linux_arm64", "darwin_arm64")
PLUGIN = "vault-plugin-secrets-pgp"
PROGRAMS = (PLUGIN, "vault-pgp")
VERSION = re.search(r'^const Version = "([^"]+)"',
                    (ROOT / "internal/backend/backend.go").read_text(), re.M)[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksums(mapping):
    return "".join(f"{mapping[name]}  {name}\n" for name in sorted(mapping)).encode()


def archive_name(version, target):
    return f"vault-pgp-{version}-{target}.tar.gz"


def go_info(path, name, target):
    lines = subprocess.check_output(["go", "version", "-m", path], text=True).splitlines()
    toolchain = lines[0].rsplit(": ", 1)[-1]
    modules = []
    settings = {}
    for line in lines[1:]:
        parts = line.strip().split("\t")
        if parts[0] == "path":
            require(parts[1] == "github.com/jeremymefford/vault-pgp-plugin/cmd/" + name, "Unexpected main package")
        elif parts[0] == "dep":
            modules.append(dict(path=parts[1], version=parts[2], checksum=parts[3]))
        elif parts[0] == "=>":
            raise ValueError("Module replacements require release review")
        elif parts[0] == "build":
            key, _, value = parts[1].partition("=")
            settings[key] = value
    require(modules and settings.get("CGO_ENABLED") == "0" and settings.get("-trimpath") == "true",
            f"Missing modules or unexpected flags for {name}")
    require(target == settings["GOOS"] + "_" + settings["GOARCH"], "Platform mismatch")
    return dict(toolchain=toolchain, dependencies=modules)


def build(target, name, work, inputs):
    system, arch = target.split("_")
    if inputs:
        path = inputs / (name + "_" + target)
        if not path.is_file():
            path = inputs / name
        binary = path.read_bytes()
        expected = f"{sha(binary)}  {path.name}"
        require(expected in (inputs / "SHA256SUMS").read_text().splitlines(),
                f"Checksum mismatch for {path.name}")
    else:
        path = work / name
        env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0",
                   GOWORK="off", GOFLAGS="", GOENV="off", GOAMD64="v1", GOARM64="v8.0")
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-o", path, "./cmd/" + name], cwd=ROOT, env=env, check=True)
        binary = path.read_bytes()
    return binary, go_info(path, name, target)


def notices(programs):
    """Match license files to the modules recorded in the actual executables."""
    env = dict(os.environ, GOWORK="off", GOFLAGS="", GOENV="off")
    modules = {}
    for program in programs.values():
        for dep in program["dependencies"]:
            identity = dep["version"], dep["checksum"]
            require(modules.setdefault(dep["path"], identity) == identity, "Conflicting dependency versions")
    root = Path(subprocess.check_output(["go", "env", "GOROOT"], env=env, text=True).strip())
    version = (root / "VERSION").read_text().splitlines()[0]
    require(all(p["toolchain"] == version for p in programs.values()), "Use the build toolchain for notices")
    # Some package managers move the Go license up one level from GOROOT.
    license_path = root / "LICENSE"
    if not license_path.exists():
        license_path = root.parent / "LICENSE"
    parts = [f"Go {version}", license_path.read_text(), (root / "PATENTS").read_text()]
    rows = subprocess.check_output(
        ["go", "list", "-mod=readonly", "-m", "-f", "{{.Path}}\t{{.Version}}\t{{.Sum}}\t{{.Dir}}",
         *sorted(modules)], cwd=ROOT, env=env, text=True)
    for row in rows.splitlines():
        name, release, checksum, directory = row.split("\t")
        require(directory and modules.pop(name) == (release, checksum), f"Dependency mismatch for {name}")
        files = [p for p in sorted(Path(directory).iterdir())
                 if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "PATENTS"))]
        require(any(p.name.upper().startswith(("LICENSE", "COPYING")) for p in files),
                f"Missing license for {name}")
        parts.append(f"===== {name} {release} =====")
        for path in files:
            parts.extend([path.name, path.read_text()])
    require(not modules, "Missing module notices")
    return ("\n\n".join(parts) + "\n").encode()


def bundle(version, target, inputs, work):
    files = {}
    programs = {}
    for name in PROGRAMS:
        files[name], programs[name] = build(target, name, work, inputs)
        programs[name]["sha256"] = sha(files[name])
    require(version.encode() in files[PLUGIN], "Plugin version mismatch")
    manifest = dict(version=version, target=target, programs=programs)
    files["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    files["THIRD_PARTY_NOTICES.txt"] = notices(programs)
    for name in (ROOT / "scripts/release-files.txt").read_text().splitlines():
        path = ROOT / name
        require(name not in files and name != "SHA256SUMS" and path.is_file()
                and not Path(name).is_absolute() and ".." not in Path(name).parts
                and path.resolve() == path, "Unexpected documentation input")
        files[name] = path.read_bytes()
    files["SHA256SUMS"] = checksums({name: sha(data) for name, data in files.items()})
    dest = work / archive_name(version, target)
    with dest.open("wb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
    ) as compressed, tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, content in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o755 if name in PROGRAMS else 0o644
            archive.addfile(entry, io.BytesIO(content))
    return dest


def verify(directory, version):
    sums = {}
    for target in TARGETS:
        path = directory / archive_name(version, target)
        sums[path.name] = sha(path.read_bytes())
    require((directory / "SHA256SUMS").read_bytes() == checksums(sums), "Archive checksum mismatch")
    for target in TARGETS:
        entries = {}
        with tarfile.open(directory / archive_name(version, target), "r:gz") as archive:
            for item in archive:
                name = item.name
                require(item.isfile() and not Path(name).is_absolute() and ".." not in Path(name).parts
                        and name not in entries, "Unexpected archive entry")
                require(item.mode == (0o755 if name in PROGRAMS else 0o644), "Unexpected file mode")
                content = archive.extractfile(item).read()
                entries[name] = sha(content)
                if name == "manifest.json":
                    manifest = json.loads(content)
                elif name == "SHA256SUMS":
                    inner = content
        require(set(PROGRAMS + ("LICENSE", "THIRD_PARTY.md", "THIRD_PARTY_NOTICES.txt",
                                "internal/message/testdata/LICENSE", "SECURITY.md", "CONTRIBUTING.md",
                                "docs/release.md", "manifest.json", "SHA256SUMS")) <= entries.keys(),
                "Incomplete package")
        del entries["SHA256SUMS"]
        require(inner == checksums(entries), "Member checksum mismatch")
        require(manifest["version"] == version and manifest["target"] == target, "Metadata mismatch")
        for name in PROGRAMS:
            require(entries[name] == manifest["programs"][name]["sha256"], "Binary checksum mismatch")
    print(f"Verified {len(sums)} packages in {directory}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--out", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bin-dir", type=Path, help="package checksummed existing builds")
    mode.add_argument("--verify", action="store_true", help="verify existing archives only")
    args = parser.parse_args()
    version = args.version
    require(re.fullmatch(r"v\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?", version), "Invalid version")
    directory = args.out or ROOT / "bin/release" / version
    if args.verify:
        verify(directory, version)
        return
    require(args.bin_dir or version == VERSION, "Version must match backend")
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as scratch:
        work = Path(scratch)
        archives = [bundle(version, target, args.bin_dir, work) for target in TARGETS]
        sums = work / "SHA256SUMS"
        sums.write_bytes(checksums({path.name: sha(path.read_bytes()) for path in archives}))
        verify(work, version)
        for path in archives + [sums]:
            path.replace(directory / path.name)
    print(f"Packaged {version} in {directory}")


if __name__ == "__main__":
    main()
