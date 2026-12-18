#!/usr/bin/env bash
# Container entry point. Mount the verified Linux binaries and license read-only.
set -euo pipefail
umask 077
export HOME=/tmp VAULT_ADDR=http://127.0.0.1:8200
unset VAULT_TOKEN VAULT_NAMESPACE VAULT_LICENSE_PATH
cli=/work/vault
plugin=vault-plugin-secrets-pgp
[[ $(uname -s) == Linux && -f /work/license && -x /plugins/$plugin ]]
[[ $("$cli" version) == *+ent* ]]
echo 'plugin_directory = "/plugins"' >/tmp/server.hcl
VAULT_LICENSE_PATH=/work/license "$cli" server -dev -dev-no-store-token -config=/tmp/server.hcl \
  -dev-listen-address=127.0.0.1:8200 >/tmp/start.log 2>&1 &
pid=$!
cleanup() {
  kill "$pid" 2>/dev/null || true
  wait "$pid" || true
}
trap cleanup EXIT
for ((i=0; i<300; i++)); do
  kill -0 "$pid" || exit 1
  if grep -q '^Root Token: ' /tmp/start.log; then break; fi
  sleep 0.1
done
VAULT_TOKEN=$(awk '/^Root Token: / {print $3;exit}' /tmp/start.log)
[[ -n $VAULT_TOKEN ]]
export VAULT_TOKEN
digest=$(sha256sum "/plugins/$plugin" | cut -d' ' -f1)
"$cli" plugin register -sha256="$digest" -command="$plugin" secret pgp
"$cli" secrets enable -path=pgp pgp
"$cli" audit enable file file_path=/tmp/audit.log >/dev/null
[[ $("$cli" read -field=pqc_mode pgp/health) == required ]]
echo "Linux $(uname -m), $("$cli" version), plugin $("$cli" read -field=version pgp/health), sha256=$digest"
msg=$(head -c 1024 /dev/urandom | base64 -w0)
for profile in pqc-hybrid pqc-high; do
  "$cli" write "pgp/keys/$profile" profile="$profile" >/dev/null
  "$cli" write -field=ciphertext "pgp/encrypt/$profile" plaintext="$msg" >"/tmp/$profile"
  "$cli" write -field=signature "pgp/sign/$profile" input="$msg" >"/tmp/$profile.sig"
  "$cli" write -f "pgp/keys/$profile/rotate" >/dev/null
done
"$cli" plugin reload -type=secret -plugin=pgp
for profile in pqc-hybrid pqc-high; do
  [[ $("$cli" write -field=plaintext "pgp/decrypt/$profile" ciphertext=@"/tmp/$profile") == "$msg" ]]
  [[ $("$cli" write -field=valid "pgp/verify/$profile" input="$msg" signature=@"/tmp/$profile.sig") == true ]]
done
"$cli" write pgp/keyrings/team recipients=pqc-hybrid,pqc-high signers=pqc-high >/dev/null
"$cli" write pgp/roles/ops keyring=team signing_key=pqc-high decryption_key=pqc-hybrid >/dev/null
"$cli" write -field=ciphertext pgp/sign-encrypt/ops plaintext="$msg" >/tmp/mail
[[ $("$cli" write -field=plaintext pgp/decrypt-verify/ops ciphertext=@/tmp/mail) == "$msg" ]]
"$cli" write pgp/config pqc_mode=permissive >/dev/null
for profile in gnupg legacy-rsa; do
  if "$cli" write pgp/keys/blocked profile="$profile" >/dev/null 2>&1; then exit 1; fi
done
echo "Linux rotation, reload, older ciphertext and signatures, signed role and denylist passed"
