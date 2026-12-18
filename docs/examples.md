# Send and receive a signed message

These examples assume a fresh mount at `pgp/` and an authenticated Vault CLI. Use a test namespace and the sample data below. The CLI sends bytes encoded as base64 and stores the OpenPGP message in an ASCII armored file. The Go client handles base64 for you.

## Set up the identities

Run these commands once with an administrative identity. Alice signs messages. Bob receives them. The keyring lists Alice as the allowed signer and Bob as both recipient and decryptor.

```sh
vault write pgp/keys/alice name_real=Alice email=alice@example.test
vault write pgp/keys/bob name_real=Bob email=bob@example.test
vault write pgp/keyrings/team recipients=bob signers=alice decryptors=bob
vault write pgp/roles/mail signing_key=alice decryption_key=bob keyring=team
vault read pgp/keys/alice
vault read -field=public_key pgp/export/public/alice > alice.asc
```

The [sender](../examples/policies/send.hcl) and [receiver](../examples/policies/receive.hcl) policies grant one operation each. Install them from the repository root and assign each policy to the corresponding application identity. Both policies rely on the administrator controlling the role and keyring.

```sh
vault policy write mail-send examples/policies/send.hcl
vault policy write mail-receive examples/policies/receive.hcl
```

## Exchange a message

As the sender, run

```sh
printf 'shipment 123' | base64 | tr -d '\n' | \
  vault write -field=ciphertext pgp/sign-encrypt/mail plaintext=- > message.asc
```

Transfer `message.asc` to the receiver. As the receiver, run

```sh
encoded=$(vault write -field=plaintext pgp/decrypt-verify/mail ciphertext=@message.asc) &&
  printf '%s' "$encoded" | base64 -d
```

The expected output is `shipment 123`. Check the Vault command's exit status before using the decoded bytes.

## Use the Go client

Pass an authenticated `*api.Client` for the appropriate workload. A sender and receiver can run in separate processes.

```go
package mail

import (
    "context"

    "github.com/hashicorp/vault/api"
    "github.com/jeremymefford/vault-pgp-plugin/pkg/client"
)

func Send(ctx context.Context, v *api.Client, payload []byte) (string, error) {
    pgp, err := client.New(v, "pgp")
    if err != nil {
        return "", err
    }
    return pgp.SignEncrypt(ctx, "mail", payload)
}

func Receive(ctx context.Context, v *api.Client, armor string) ([]byte, error) {
    pgp, err := client.New(v, "pgp")
    if err != nil {
        return nil, err
    }
    return pgp.DecryptVerify(ctx, "mail", armor)
}
```

For detached signatures use `Sign` and `Verify`. Accept a result only when the error is nil, `Valid` is true and `Signer` matches the expected fingerprint. Direct key and keyring endpoints require their own ACL grants.

## Run the local smoke test

Build both binaries with `make build` first. The test uses Bash, the Vault CLI, Python 3, jq, shasum and base64. It starts its own loopback Vault dev server and removes the temporary home and plugin directory on exit.

```sh
./scripts/smoke.sh
./scripts/smoke.sh --gpg
```

The second command additionally requires GnuPG with `gpgconf`. It sets the temporary mount to permissive mode, generates a disposable local GnuPG key and tests encrypted messages and detached signatures in both directions. This exercises the classical `gnupg` profile only.

### Vault Enterprise

The target release is [Vault Enterprise 2.2.2+ent](https://releases.hashicorp.com/vault/). Select the executable explicitly to use the same binary for the server and CLI. Supply an existing [license file](https://developer.hashicorp.com/vault/docs/license/change-license) by absolute path.

```sh
VAULT_BIN=/opt/vault-enterprise/bin/vault \
VAULT_LICENSE_PATH=/etc/vault.d/license.hclic \
  ./scripts/smoke.sh
```

The script passes the license path only to the Enterprise server. It discards server logs and ignores inline licenses, existing Vault tokens and server addresses. Without `VAULT_BIN`, it looks up `vault` on `PATH`. The test rotates the demo subkeys, [reloads the plugin mount](https://developer.hashicorp.com/vault/docs/commands/plugin/reload) and checks decryption of messages created before and after rotation. For server restarts, failover and recovery, run the separate [Enterprise Raft drill](operations.md#reproduce-the-enterprise-drill).

HashiCorp also publishes a `2.2.2+ent.fips1403` build. The OpenPGP plugin runs in its own process. Selecting that server binary alone establishes no FIPS validation for the plugin or its OpenPGP operations.
