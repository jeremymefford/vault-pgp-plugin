#!/usr/bin/env bash
# Build one optional, version-pinned test peer outside the plugin module.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${TMPDIR:-/tmp}/compat.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
suite='TestPeer'
peer="$work/peer"
case ${1:-} in
  openpgpjs)
    suite='TestPeer/(gnupg|legacy-rsa)$'
    curl -fsS https://registry.npmjs.org/openpgp/-/openpgp-6.3.3.tgz -o "$work/peer.tgz"
    hash=$(openssl dgst -sha512 -binary "$work/peer.tgz" | openssl base64 -A)
    [[ $hash == W0foQI+Zb7/TCy7Z50gqZejYe3oJkiZJ9OSV4ImuRT8MmoKOJhtAMvRm6w9STlyYluLiuezG7+0Qdqbcmmx7ig== ]] || exit 1
    tar -xzf "$work/peer.tgz" -C "$work" package/dist/node/openpgp.mjs
    cp scripts/compat/peer.mjs "$work/"
    printf '#!/bin/bash\nexec %q %q "$@"\n' "$(command -v node)" "$work/peer.mjs" >"$peer"
    chmod 700 "$peer"
    ;;
  gopenpgp)
    (cd scripts/compat/gopen
     export GOWORK=off
     go mod download
     go mod verify
     go build -mod=readonly -o "$peer" .)
    ;;
  sequoia)
    cargo build --locked --manifest-path scripts/compat/sq/Cargo.toml --target-dir "$work/build"
    peer="$work/build/debug/sq-peer"
    ;;
  bouncycastle)
    for lib in bcpg bcprov bcutil; do
      case $lib in
        bcpg) hash=e947b0a18f4f5fc62c925b65f0eaf5987ed3605c6f8b42147d8ac72f11351234 ;;
        bcprov) hash=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa ;;
        bcutil) hash=af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0 ;;
      esac
      jar="$lib-jdk18on-1.87.jar"
      curl -fsS "https://repo.maven.apache.org/maven2/org/bouncycastle/$lib-jdk18on/1.87/$jar" -o "$work/$jar"
      (cd "$work" && echo "$hash  $jar" | shasum -a 256 -c -)
    done
    javac -cp "$work/*" -d "$work" scripts/compat/Peer.java
    printf '#!/bin/bash\nexec %q -cp %q Peer "$@"\n' "$(command -v java)" "$work:$work/*" >"$peer"
    chmod 700 "$peer"
    ;;
  gnupg)
    suite='TestPeer/(gnupg|legacy-rsa)$'
    bin=${GPG_BINDIR:?set GPG_BINDIR to the absolute GnuPG 2.2.44 bin directory}
    [[ $bin == /* && -x $bin/gpgconf && -x $bin/gpg-agent ]] || exit 1
    [[ $(env -i HOME="$work" "$bin/gpg" --version) == 'gpg (GnuPG) 2.2.44'* ]] || exit 1
    printf '#!/bin/bash\nexport PATH=%q:/usr/bin:/bin\nexec %q "$@"\n' "$bin" "$PWD/scripts/compat/gpg.sh" >"$peer"
    chmod 700 "$peer"
    ;;
  *) echo "Usage: $0 openpgpjs|gopenpgp|sequoia|bouncycastle|gnupg" >&2; exit 2 ;;
esac
COMPAT_PEER="$peer" go test -count=1 -tags compat -v -run "$suite" ./scripts/compat
