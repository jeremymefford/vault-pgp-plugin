#!/usr/bin/env bash
set -euo pipefail
if [[ ${PGP_SMOKE_CLEAN:-} != 1 ]]; then
  if [[ -n ${VAULT_LICENSE_PATH:-} && ( $VAULT_LICENSE_PATH != /* || ! -f $VAULT_LICENSE_PATH ) ]]; then
    echo "VAULT_LICENSE_PATH must be an absolute path to a regular file" >&2
    exit 2
  fi
  exec env -i PATH="$PATH" PGP_SMOKE_CLEAN=1 VAULT_BIN="${VAULT_BIN:-}" \
    VAULT_LICENSE_PATH="${VAULT_LICENSE_PATH:-}" bash "$0" "$@"
fi
license_path=${VAULT_LICENSE_PATH:-}
unset VAULT_LICENSE_PATH
cli=${VAULT_BIN:-$(command -v vault || true)}
unset VAULT_BIN
if [[ $cli != /* || ! -f $cli || ! -x $cli ]]; then
  echo "Set VAULT_BIN to an absolute path to an executable Vault binary" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
umask 077
binary=vault-plugin-secrets-pgp
[[ -x bin/$binary ]] || { echo "Build bin/$binary first" >&2; exit 1; }
case ${1:-} in ''|--gpg) ;; *) echo "Usage: $0 [--gpg]" >&2; exit 2;; esac
tmp=$(mktemp -d /tmp/vpgp.XXXXXXXX)
tmp=$(cd "$tmp" && pwd -P)
export HOME="$tmp" GNUPGHOME="$tmp/gpg"
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  if [[ -d $GNUPGHOME ]]; then
    gpgconf --homedir "$GNUPGHOME" --kill gpg-agent || true
  fi
  if [[ -d $tmp/recovery ]]; then
    gpgconf --homedir "$tmp/recovery" --kill gpg-agent || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
if [[ -n $license_path && $("$cli" version) != *+ent* ]]; then
  echo "VAULT_LICENSE_PATH requires a Vault Enterprise binary" >&2
  exit 2
fi
mkdir "$tmp/plugins"
cp "bin/$binary" "$tmp/plugins/"
printf 'plugin_directory = "%s/plugins"\n' "$tmp" > "$tmp/config.hcl"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export VAULT_ADDR="http://127.0.0.1:$port"
# Discard server output except for the disposable dev token.
(
  if [[ -n $license_path ]]; then export VAULT_LICENSE_PATH="$license_path"; fi
  exec "$cli" server -dev -dev-no-store-token -dev-listen-address="127.0.0.1:$port" \
    -config="$tmp/config.hcl"
) > >(while IFS= read -r line; do
  if [[ $line == "Root Token: "* ]]; then
    printf '%s\n' "${line#Root Token: }" >"$tmp/dev-token"
  fi
done) 2>&1 &
pid=$!
unset license_path
for ((i=0; i<150; i++)); do
  kill -0 "$pid" 2>/dev/null || break
  if [[ -s $tmp/dev-token ]]; then break; fi
  sleep 0.1
done
if [[ ! -s $tmp/dev-token ]] || ! kill -0 "$pid"; then
  echo "Dev Vault failed to start. Check binary and license configuration." >&2
  exit 1
fi
IFS= read -r VAULT_TOKEN <"$tmp/dev-token"
export VAULT_TOKEN
digest=$(shasum -a 256 "$tmp/plugins/$binary" | awk '{print $1}')
"$cli" plugin register -sha256="$digest" -command="$binary" secret pgp
"$cli" secrets enable -path=pgp pgp
"$cli" audit enable file file_path="$tmp/audit.json" >/dev/null
"$cli" read -format=json pgp/health | jq -e '.data.pqc_mode=="required" and .data.plugin_fips_validated==false' >/dev/null

msg=$(printf 'round trip' | base64)
"$cli" write pgp/keys/demo name_real=Demo email=demo@example.test >/dev/null
if [[ $("$cli" version) == *+ent* ]]; then
  "$cli" namespace create pgptest >/dev/null
  (
    export VAULT_NAMESPACE=pgptest
    "$cli" secrets enable -path=pgp pgp
    "$cli" write pgp/keys/demo name_real=Isolated profile=pqc-high >/dev/null
    "$cli" read -format=json pgp/keys/demo | jq -e '.data.profile=="pqc-high"' >/dev/null
    "$cli" write -field=ciphertext pgp/encrypt/demo plaintext="$msg" >"$tmp/other"
    [[ $("$cli" write -field=plaintext pgp/decrypt/demo ciphertext=@"$tmp/other") == "$msg" ]]
  )
  if "$cli" write pgp/decrypt/demo ciphertext=@"$tmp/other" >/dev/null 2>&1; then
    echo "Cross-namespace decryption unexpectedly succeeded" >&2
    exit 1
  fi
  echo "Enterprise namespace isolation passed"
fi
"$cli" read -format=json pgp/keys/demo | jq -e '.data.profile=="pqc-hybrid"' >/dev/null
"$cli" policy write encrypt examples/policies/encrypt.hcl
limited=$("$cli" token create -field=token -policy=encrypt -ttl=2m)
VAULT_TOKEN="$limited" "$cli" write -field=ciphertext pgp/encrypt/demo plaintext="$msg" >"$tmp/cipher"
if VAULT_TOKEN="$limited" "$cli" write pgp/decrypt/demo ciphertext=@"$tmp/cipher" >"$tmp/deny" 2>&1; then
  echo "Unexpected decryption permission" >&2
  exit 1
fi
grep -q '403' "$tmp/deny"
[[ $("$cli" write -field=plaintext pgp/decrypt/demo ciphertext=@"$tmp/cipher") == "$msg" ]]
"$cli" write -field=signature pgp/sign/demo input="$msg" >"$tmp/sig"
[[ $("$cli" write -field=valid pgp/verify/demo input="$msg" signature=@"$tmp/sig") == true ]]
"$cli" write pgp/keyrings/team recipients=demo signers=demo decryptors=demo >/dev/null
"$cli" write pgp/roles/mail signing_key=demo decryption_key=demo keyring=team >/dev/null
"$cli" write -field=ciphertext pgp/sign-encrypt/mail plaintext="$msg" >"$tmp/mail"
[[ $("$cli" write -field=plaintext pgp/decrypt-verify/mail ciphertext=@"$tmp/mail") == "$msg" ]]
"$cli" write -f pgp/keys/demo/rotate >/dev/null
"$cli" plugin reload -type=secret -plugin=pgp
[[ $("$cli" read -field=generation pgp/keys/demo) == 2 ]]
[[ $("$cli" write -field=plaintext pgp/decrypt/demo ciphertext=@"$tmp/cipher") == "$msg" ]]
"$cli" write -field=ciphertext pgp/encrypt/demo plaintext="$msg" >"$tmp/rotated"
[[ $("$cli" write -field=plaintext pgp/decrypt/demo ciphertext=@"$tmp/rotated") == "$msg" ]]
if grep -Fq "$msg" "$tmp/audit.json"; then
  echo "Unexpected plaintext in audit log" >&2
  exit 1
fi
jq -e -s 'any(.[]; .request.path=="pgp/encrypt/demo" and (.request.data.plaintext // "" | startswith("hmac-sha256:")))' "$tmp/audit.json" >/dev/null
echo "Vault audit HMAC check passed"
demo_fp=$("$cli" read -field=fingerprint pgp/keys/demo)
printf 'round trip' >"$tmp/file"
bin/vault-pgp encrypt-file -mount pgp -key demo -fingerprint "$demo_fp" -in "$tmp/file" -out "$tmp/file.pgp"
[[ $(base64 <"$tmp/file.pgp" | tr -d '\n' | "$cli" write -field=plaintext pgp/decrypt/demo format=binary ciphertext=-) == "$msg" ]]
bin/vault-pgp encrypt-file -failover -mount pgp -key demo -fingerprint "$demo_fp" -in "$tmp/file" -out "$tmp/file-ha.pgp"
[[ $(base64 <"$tmp/file-ha.pgp" | tr -d '\n' | "$cli" write -field=plaintext pgp/decrypt/demo format=binary ciphertext=-) == "$msg" ]]
for mode in embedded cleartext; do
  "$cli" write -field=message "pgp/sign-$mode/demo" input="$msg" >"$tmp/signed"
  [[ $("$cli" write -field=plaintext "pgp/verify-keyring-$mode/team" message=@"$tmp/signed") == "$msg" ]]
done
"$cli" read -field=public_key pgp/keyrings/team/export >"$tmp/bundle"
"$cli" write -format=json pgp/import/keyring public_key=@"$tmp/bundle" | jq -e '.data.created==1 and .data.keys[0].state=="pending"' >/dev/null
"$cli" write -format=json pgp/import/keyring public_key=@"$tmp/bundle" | jq -e '.data.unchanged==1' >/dev/null
printf '{"batch_input":[{"plaintext":"YQ=="},{"plaintext":"Yg=="}]}' | \
  "$cli" write -format=json pgp/batch/encrypt/demo - | jq '{batch_input:.data.batch_results}' | \
  "$cli" write -format=json pgp/batch/decrypt/demo - | jq -e '[.data.batch_results[].plaintext]==["YQ==","Yg=="]' >/dev/null
echo "Pinned file encryption, standalone signatures, staged keyring and batch passed"

python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_hex(32))' >"$tmp/password"
if "$cli" write pgp/export/private/demo expected_fingerprint="$demo_fp" passphrase=@"$tmp/password" >/dev/null 2>&1; then
  echo "Non-exportable identity permitted export" >&2
  exit 1
fi
backup_fp=$("$cli" write -field=fingerprint pgp/keys/backup name_real=Backup exportable=true)
"$cli" write pgp/keys/backup/subkeys usage=encrypt expiration=48h revision=1 >/dev/null
"$cli" write -field=private_key pgp/export/private/backup expected_fingerprint="$backup_fp" passphrase=@"$tmp/password" >"$tmp/protected"
"$cli" write pgp/import/private/restore private_key=@"$tmp/protected" passphrase=@"$tmp/password" expected_fingerprint="$backup_fp" >/dev/null
"$cli" write -field=ciphertext pgp/encrypt/backup plaintext="$msg" >"$tmp/backup.pgp"
[[ $("$cli" write -field=plaintext pgp/decrypt/restore ciphertext=@"$tmp/backup.pgp") == "$msg" ]]
jq -e -s 'any(.[]; .type=="response" and .request.path=="pgp/export/private/backup" and (.request.data.passphrase | startswith("hmac-sha256:")) and (.response.data.private_key | startswith("hmac-sha256:")))' "$tmp/audit.json" >/dev/null
if grep -Fq -f "$tmp/password" "$tmp/audit.json"; then
  echo "Passphrase in audit log" >&2
  exit 1
fi
# Use Vault's native one-time wrapping and keep the token out of argv.
sed 's,/portable",/backup",' examples/policies/wrapped-export.hcl | "$cli" policy write wrapped-export - >/dev/null
exporter=$("$cli" token create -field=token -policy=wrapped-export -ttl=2m)
if VAULT_TOKEN="$exporter" "$cli" write pgp/export/private/backup expected_fingerprint="$backup_fp" passphrase=@"$tmp/password" >"$tmp/denied" 2>&1; then
  echo "Wrapping policy permitted an unwrapped export" >&2
  exit 1
fi
grep -q '403' "$tmp/denied"
VAULT_TOKEN="$exporter" "$cli" write -wrap-ttl=1m -format=json pgp/export/private/backup expected_fingerprint="$backup_fp" passphrase=@"$tmp/password" >"$tmp/wrap.json"
jq -e '.data == null and (.wrap_info.token | length > 0)' "$tmp/wrap.json" >/dev/null
wrapping_token=$(jq -r '.wrap_info.token' "$tmp/wrap.json")
VAULT_TOKEN="$wrapping_token" "$cli" unwrap -field=private_key >"$tmp/unwrapped"
# Prove the wrapped export can restore the pinned identity and recover data.
"$cli" write pgp/import/private/unwrapped private_key=@"$tmp/unwrapped" passphrase=@"$tmp/password" expected_fingerprint="$backup_fp" >/dev/null
[[ $("$cli" write -field=plaintext pgp/decrypt/unwrapped ciphertext=@"$tmp/backup.pgp") == "$msg" ]]
unset wrapping_token exporter
"$cli" plugin reload -type=secret -plugin=pgp
[[ $("$cli" write -field=plaintext pgp/decrypt/restore ciphertext=@"$tmp/backup.pgp") == "$msg" ]]
echo "Protected export, response wrapping, import, subkey generation and audit checks passed"
"$cli" write -field=signature pgp/sign/backup input="$msg" >"$tmp/old.sig"
"$cli" write pgp/keys/backup/rotate-primary revision=2 name_real=Replacement >/dev/null
[[ $("$cli" write -field=plaintext pgp/recover/backup generation=2 expected_fingerprint="$backup_fp" ciphertext=@"$tmp/backup.pgp") == "$msg" ]]
"$cli" write pgp/keys/backup/retire-primary generation=1 revision=3 expected_fingerprint="$backup_fp" >/dev/null
if "$cli" write pgp/recover/backup generation=2 expected_fingerprint="$backup_fp" ciphertext=@"$tmp/backup.pgp" >/dev/null 2>&1; then
  echo "Retired private primary still usable" >&2
  exit 1
fi
[[ $("$cli" write -field=valid pgp/verify-history/backup generation=2 expected_fingerprint="$backup_fp" input="$msg" signature=@"$tmp/old.sig") == true ]]
echo "Replaced primary retirement and historical verification passed"

python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64encode(bytes(range(256))*16384))' >"$tmp/limit.b64"
part_request() {
  python3 -c 'import json,sys; s=sys.stdin.read(); n=524288; print(json.dumps({"format":"binary",sys.argv[1]+"_parts":[s[i:i+n] for i in range(0,len(s),n)]}))' "$1"
}
part_request plaintext <"$tmp/limit.b64" | "$cli" write -field=ciphertext pgp/encrypt/demo - >"$tmp/limit.pgp"
part_request ciphertext <"$tmp/limit.pgp" | "$cli" write -field=plaintext pgp/decrypt/demo - >"$tmp/limit.out"
cmp "$tmp/limit.b64" "$tmp/limit.out"
echo "4 MiB binary round trip passed"
"$cli" read -format=json pgp/config/crypto-policy | jq -e '.data.allow_mixed_recipients==false and .data.minimum_symmetric_cipher=="AES256"' >/dev/null
"$cli" read -format=json "pgp/fingerprints/$demo_fp" | jq -e 'any(.data.matches[]; .name=="demo")' >/dev/null
"$cli" write pgp/keys/teamkey name_real=Operator subkey_lifetime=180d renew_before=15d rotation_enabled=true rotate_signing_subkeys=false >/dev/null
"$cli" write pgp/keys/teamkey/identities name_real=Temporary >/dev/null
id=$("$cli" read -format=json pgp/keys/teamkey/identities | jq -er '.data.ids|to_entries[] |select(.value=="Temporary")|.key')
"$cli" write -f "pgp/keys/teamkey/identities/$id/revoke" >/dev/null
sub=$("$cli" read -format=json pgp/keys/teamkey/subkeys | jq -er '.data.subkeys[]|select(.encrypt)|.fingerprint')
"$cli" write "pgp/keys/teamkey/subkeys/$sub/expire" expiration=160d >/dev/null
"$cli" write "pgp/keys/teamkey/subkeys/$sub/revoke" reason=retired >/dev/null
"$cli" read -format=json pgp/keys/teamkey/subkeys | jq -e 'any(.data.subkeys[]; .encrypt and .revoked)' >/dev/null
echo "Fingerprint, targeted lifecycle and rotation policy passed"
echo "Vault OpenPGP smoke passed"

if [[ ${1:-} == --gpg ]]; then
  mkdir "$GNUPGHOME"
  printf '%s' '{"pqc_mode":"permissive","allow_passphrase":true,"recovery_only_profiles":[]}' | "$cli" write pgp/config/crypto-policy - >/dev/null
  "$cli" write -field=ciphertext pgp/passphrase/encrypt passphrase=@"$tmp/password" plaintext="$msg" >"$tmp/pw.asc"
  [[ $("$cli" write -field=plaintext pgp/passphrase/decrypt passphrase=@"$tmp/password" ciphertext=@"$tmp/pw.asc") == "$msg" ]]
  echo "Opt-in symmetric message round trip passed"
  "$cli" write pgp/keys/classic name_real=Classic email=classic@example.test profile=gnupg exportable=true >/dev/null
  "$cli" read -field=public_key pgp/export/public/classic | gpg --batch --import
  fp=$("$cli" read -field=fingerprint pgp/keys/classic)
  printf 'round trip' >"$tmp/msg"
  gpg --batch --armor --trust-model always --recipient "$fp" --output "$tmp/ext.asc" --encrypt "$tmp/msg"
  [[ $("$cli" write -field=plaintext pgp/decrypt/classic ciphertext=@"$tmp/ext.asc") == "$msg" ]]
  "$cli" write -field=signature pgp/sign/classic input="$msg" >"$tmp/sig.asc"
  gpg --batch --status-fd=3 --verify "$tmp/sig.asc" "$tmp/msg" 3>"$tmp/status"
  awk -v fp="$fp" '$2=="VALIDSIG" && $NF==fp {found=1} END {exit !found}' "$tmp/status"

  uid='Local Test <local@example.test>'
  generate() { gpg --batch --pinentry-mode loopback --passphrase '' "$@"; }
  generate --quick-generate-key "$uid" ed25519 cert,sign 1d
  ext=$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10;exit}')
  generate --quick-add-key "$ext" cv25519 encr 1d
  gpg --batch --armor --export "$ext" >"$tmp/pub.asc"
  "$cli" write pgp/import/public/peer public_key=@"$tmp/pub.asc" expected_fingerprint="$ext" >/dev/null
  "$cli" write -field=ciphertext pgp/encrypt/peer plaintext="$msg" >"$tmp/from-vault.asc"
  gpg --batch --output "$tmp/plain" --decrypt "$tmp/from-vault.asc"
  cmp "$tmp/msg" "$tmp/plain"
  gpg --batch --armor --local-user "$ext" --output "$tmp/from-peer.asc" --detach-sign "$tmp/msg"
  [[ $("$cli" write -field=valid pgp/verify/peer input="$msg" signature=@"$tmp/from-peer.asc") == true ]]
  for mode in embedded cleartext; do
    "$cli" write -field=message "pgp/sign-$mode/classic" input="$msg" >"$tmp/signed-$mode"
    gpg --batch --verify "$tmp/signed-$mode"
  done
  "$cli" write -field=private_key pgp/export/private/classic expected_fingerprint="$fp" passphrase=@"$tmp/password" >"$tmp/wrapped.asc"
  protected_gpg() { gpg --batch --pinentry-mode loopback --passphrase-fd 0 "$@" <"$tmp/password"; }
  protected_gpg --import "$tmp/wrapped.asc"
  protected_gpg --armor --export-secret-keys "$fp" >"$tmp/full.asc"
  "$cli" write pgp/import/private/gpgfull private_key=@"$tmp/full.asc" passphrase=@"$tmp/password" expected_fingerprint="$fp" >/dev/null
  [[ $("$cli" write -field=plaintext pgp/decrypt/gpgfull ciphertext=@"$tmp/ext.asc") == "$msg" ]]
  protected_gpg --armor --export-secret-subkeys "$fp" >"$tmp/subkeys.asc"
  "$cli" write pgp/import/subkeys/offline private_key=@"$tmp/subkeys.asc" passphrase=@"$tmp/password" expected_fingerprint="$fp" >/dev/null
  [[ $("$cli" write -field=plaintext pgp/decrypt/offline ciphertext=@"$tmp/ext.asc") == "$msg" ]]
  "$cli" write -field=signature pgp/sign/offline input="$msg" >"$tmp/offline.asc"
  gpg --batch --verify "$tmp/offline.asc" "$tmp/msg"
  if "$cli" write -f pgp/keys/offline/rotate >/dev/null 2>&1; then
    echo "Unexpected certification with offline primary" >&2
    exit 1
  fi
  protected_gpg --quick-add-key "$fp" cv25519 encr 1d
  protected_gpg --armor --export-secret-subkeys "$fp" >"$tmp/updated.asc"
  [[ $("$cli" write -field=generation pgp/import/refresh-subkeys/offline private_key=@"$tmp/updated.asc" passphrase=@"$tmp/password" expected_fingerprint="$fp" revision=1) == 2 ]]
  if "$cli" write pgp/import/refresh-subkeys/offline private_key=@"$tmp/subkeys.asc" passphrase=@"$tmp/password" expected_fingerprint="$fp" revision=2 >/dev/null 2>&1; then
    echo "Incomplete offline update accepted" >&2
    exit 1
  fi
  gpg --batch --armor --trust-model always --recipient "$fp" --output "$tmp/updated-msg.asc" --encrypt "$tmp/msg"
  for file in ext updated-msg; do
    [[ $("$cli" write -field=plaintext pgp/decrypt/offline ciphertext=@"$tmp/$file.asc") == "$msg" ]]
  done
  echo "GnuPG secret subkeys, offline rotation and rollback checks passed"
  rsa=$("$cli" write -field=fingerprint pgp/keys/rsa profile=legacy-rsa name_real=RSA)
  "$cli" read -field=public_key pgp/export/public/rsa | gpg --batch --import
  gpg --batch --with-colons --list-keys "$rsa" | awk -F: '$1=="pub" && $3==4096{ok=1} END{exit !ok}'
  gpg --batch --armor --trust-model always --recipient "$rsa" --output "$tmp/rsa.asc" --encrypt "$tmp/msg"
  [[ $("$cli" write -field=plaintext pgp/decrypt/rsa ciphertext=@"$tmp/rsa.asc") == "$msg" ]]
  "$cli" write -field=signature pgp/sign/rsa input="$msg" >"$tmp/rsa.sig"
  gpg --batch --verify "$tmp/rsa.sig" "$tmp/msg"
  echo "GnuPG interoperability and RSA-4096 passed"
  "$cli" write pgp/config/crypto-policy recovery_only_profiles=gnupg,legacy-rsa >/dev/null
  "$cli" plugin reload -type=secret -plugin=pgp
  "$cli" read -format=json pgp/config/crypto-policy | jq -e '.data.recovery_only_profiles==["gnupg","legacy-rsa"]' >/dev/null
  for key in rsa classic; do
    "$cli" read -format=json "pgp/keys/$key" | jq -e '.data.recovery_only' >/dev/null
    if "$cli" write "pgp/encrypt/$key" plaintext="$msg" >/dev/null 2>&1 ||
       "$cli" write "pgp/sign/$key" input="$msg" >/dev/null 2>&1 ||
       "$cli" write -f "pgp/keys/$key/rotate" >/dev/null 2>&1; then
      echo "Restricted key permitted new use" >&2
      exit 1
    fi
    "$cli" read -field=public_key "pgp/export/public/$key" >/dev/null
  done
  for profile in gnupg legacy-rsa; do
    if "$cli" write pgp/keys/blocked profile="$profile" >/dev/null 2>&1; then
      echo "Restricted profile permitted creation" >&2
      exit 1
    fi
  done
  [[ $("$cli" write -field=plaintext pgp/decrypt/rsa ciphertext=@"$tmp/rsa.asc") == "$msg" ]]
  [[ $("$cli" write -field=plaintext pgp/decrypt/classic ciphertext=@"$tmp/ext.asc") == "$msg" ]]
  "$cli" write -field=private_key pgp/export/private/classic expected_fingerprint="$fp" passphrase=@"$tmp/password" >"$tmp/retired.asc"
  # Use a fresh home so the earlier GnuPG import cannot satisfy recovery.
  mkdir -m 700 "$tmp/recovery"
  protected_gpg --homedir "$tmp/recovery" --import "$tmp/retired.asc"
  protected_gpg --homedir "$tmp/recovery" --output "$tmp/recovered" --decrypt "$tmp/ext.asc"
  cmp "$tmp/msg" "$tmp/recovered"
  echo "Persistent recovery-only policy, historical decryption and authorized export passed"
fi
