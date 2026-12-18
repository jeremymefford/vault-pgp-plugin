#!/usr/bin/env bash
set -euo pipefail
umask 077
export GNUPGHOME="$HOME/keys"
mkdir "$GNUPGHOME"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent' EXIT
gpg_test() {
  gpg --homedir "$GNUPGHOME" --batch --no-options --pinentry-mode loopback --passphrase '' "$@"
}
gpg_test --import go.pub
gpg_test --with-colons --list-keys > go.list
go_fp=$(awk -F: '/^fpr:/ {print $10;exit}' go.list)
printf 'OpenPGP exchange\n' >plain
gpg_test --verify go.sig plain
case "$1" in
  gnupg) sign=ed25519; encrypt=cv25519 ;;
  legacy-rsa) sign=rsa3072; encrypt=rsa3072 ;;
  *) exit 2 ;;
esac
gpg_test --quick-generate-key 'Peer <peer@example.test>' "$sign" cert,sign 1d
gpg_test --with-colons --list-secret-keys > peer.list
fp=$(awk -F: '/^fpr:/ {print $10;exit}' peer.list)
gpg_test --quick-add-key "$fp" "$encrypt" encr 1d
gpg_test --export "$fp" >peer.pub
gpg_test --local-user "$fp" --output peer.sig --detach-sign plain
gpg_test --trust-model always --recipient "$go_fp" --output peer.pgp --encrypt plain
echo ready
cat >/dev/null
gpg_test --output result --decrypt go.pgp
cmp result plain
