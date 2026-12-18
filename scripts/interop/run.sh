#!/usr/bin/env bash
# Optional cross-implementation exchange. Keep Cargo artifacts outside the Go project.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vault-pgp-interop.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cp scripts/interop/{Cargo.toml,Cargo.lock,peer.rs} "$tmp/"
cargo build --locked --manifest-path "$tmp/Cargo.toml" --target-dir "$tmp/target"
PATH="$tmp/target/debug:$PATH" go test -count=1 -tags interop -v ./scripts/interop
