#!/usr/bin/env python3
"""Check the Git index without printing file contents or contacting a service."""
from pathlib import Path
import json
import re
import subprocess
import tempfile
from urllib.parse import unquote, urlsplit


def git(*args):
    return subprocess.check_output(["git", *args])


def check(root):
    errors = []
    markers = re.compile(
        r"(?m)^[ \t]*-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----\s*$"
        r"|\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{16,}"
        r"|\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}"
        r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
        r"|/(?:Users|home)/[\w.-]+/|/private/(?:var/folders|tmp)/"
    )
    documents = {}
    paths = [Path(name) for name in git("ls-files", "-z").decode().split("\0") if name]
    ignored = git("ls-files", "--cached", "--ignored", "--exclude-standard", "-z")
    if ignored:
        errors.append("Ignored files in index. Check git ls-files -ci --exclude-standard")
    for path in paths:
        file = root / path
        if file.is_symlink() or not file.is_file() or file.stat().st_size > 2 << 20:
            errors.append(f"{path} unexpected file type or size")
            continue
        try:
            content = file.read_text(encoding="utf8")
        except UnicodeDecodeError:
            errors.append(f"{path} unexpected binary content")
            continue
        if "\0" in content or markers.search(content):
            errors.append(f"{path} binary data, credential marker or local path")
        if path.suffix == ".json":
            json.loads(content)
        if path.suffix == ".md":
            documents[file] = content
    for file, content in documents.items():
        for link in re.findall(r"\]\(([^ )]+)\)", content):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target = (file.parent / unquote(url.path)).resolve() if url.path else file
            if not target.is_relative_to(root) or not target.exists():
                errors.append(f"{file.name} missing local link {link}")
            elif url.fragment and target in documents:
                heads = re.findall(r"^#+ +(.+)$", documents[target], re.M)
                anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in heads}
                if unquote(url.fragment) not in anchors:
                    errors.append(f"{file.name} missing heading {link}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Checked {len(paths)} indexed files and local links in {len(documents)} Markdown documents")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        git("checkout-index", "--all", "--prefix=" + str(root) + "/")
        check(root)
