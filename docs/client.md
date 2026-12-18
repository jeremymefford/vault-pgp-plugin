# Encrypt a local file with a Vault public certificate

Use this command for a **single recipient who can decrypt the file outside Vault**. The local client can encrypt files larger than the plugin's 4 MiB plaintext limit. A recipient whose only private key is inside this plugin cannot use its bounded decryption endpoint for a larger file. Test the recipient's OpenPGP implementation and recovery path before relying on this workflow.

## Prepare access

Use the Vault API environment variables, including `VAULT_ADDR`, `VAULT_TOKEN`, and, where applicable, `VAULT_CACERT` and `VAULT_NAMESPACE`. The command uses the Go API client directly. It does not load the Vault CLI token helper. For key `partner` on mount `pgp`, grant only the two reads needed for encryption.

```hcl
path "pgp/keys/partner" {
  capabilities = ["read"]
}
path "pgp/export/public/partner" {
  capabilities = ["read"]
}
```

Obtain the recipient's 64-digit hexadecimal primary fingerprint through a separate authenticated channel. Set `PARTNER_FINGERPRINT` to that value. Fetching the pin from the same export at runtime would defeat the independent check.

## Encrypt

```sh
go build -o bin/vault-pgp ./cmd/vault-pgp
bin/vault-pgp encrypt-file -mount pgp -key partner \
  -fingerprint "$PARTNER_FINGERPRINT" -in report.tar -out report.tar.pgp
```

The command encrypts one stable, regular input file and produces one unsigned, binary OpenPGP message. It sends no file bytes to Vault and never requests a private key. It requires an active `pqc-hybrid` or `pqc-high` certificate even on a permissive mount. It checks the primary fingerprint, certificate signatures and encryption key validity, streams into a private temporary file, then rereads the envelope to check the composite v6 recipient and AES-256 SEIPDv2 parameters. This inspection checks packet structure. Only the recipient can authenticate the encrypted content by decrypting it.

Use a trusted output directory with hard link support and space for the full ciphertext. The client checks Vault metadata again before publishing. If the revision changed during processing, verify the new recipient state before retrying. Publication fails if the destination already exists. Abrupt process termination may leave a temporary ciphertext file named `.vault-pgp-*`. The input remains untouched.

## Use the SDK

The equivalent Go call on an authenticated [client](examples.md#use-the-go-client) is

```go
err := pgp.EncryptFile(ctx, "partner", fingerprint, "report.tar", "report.tar.pgp")
```

For management operations, read the current configuration or resource first. `SetConfig` uses the revision in `Config`. `PutKeyring` and `PutRole` replace their bindings and send the revision when positive. Update roles after replacing their keyring. `DeleteRole` and `DeleteKeyring` are unconditional deletes. Use `ListKeys`, `ListRoles` and `ListKeyrings` for names.

```go
key, err := pgp.Key(ctx, "partner")
if err != nil {
    return err
}
_, err = pgp.ChangeKey(ctx, "partner", client.KeyChange{
    Action: "disable", Revision: key.Revision,
})
return err
```

`ChangeKey` accepts the lifecycle suffix of the Vault route as its action, such as `rotate`, `enable`, `expire`, `config` or `identities/revoke`. Approval and destruction additionally require `ExpectedFingerprint`. The bounded `Inspect`, `InspectMessage`, `Reencrypt` and `Recover` methods take ASCII armor. Message inspection exposes unauthenticated metadata. Re-encryption uses a role. Recovery requires an explicit key generation and its expected primary fingerprint.

## Additional Go client operations

| Task | Methods |
| --- | --- |
| Check mount and key policy | `Health`, `Capabilities`, `Inventory`, `KeyStatus`, `KeyringStatus` |
| Review a certificate | `Identities`, `Subkeys`, `Versions`, `ExportPublicGeneration` |
| Administer keys | `CreateKeyWithOptions`, `AddSubkey`, `ChangeKey`, `RetirePrimary` |
| Exchange certificates | `ImportPublic`, `UpdatePublic`, `ImportRevocation`, `ExportRevocation`, `ImportPrivate`, `ExportPrivate`, `ImportSubkeys`, `RefreshSubkeys` |
| Stage and manage a ring | `ImportKeyring`, `ExportKeyring`, `PutMember`, `RemoveMember`, `SearchKeyring` |
| Signed messages | `SignEmbedded`, `VerifyEmbedded`, `VerifyKeyringEmbedded`, `SignCleartext`, `VerifyCleartext`, `VerifyKeyringCleartext`, `VerifyHistory` |
| Group requests for one key | `BatchEncrypt`, `BatchDecrypt`, `BatchSign`, `BatchVerify` |

A verification call may return a nil error and `Valid=false`. Require
`Valid=true` and the expected signer before consuming the message.
Batch verification returns one decision per item. Each batch entry must
fit the Vault JSON string limit. Use single-message methods for larger
payloads. Only the single-message methods split transport strings automatically.
The [API reference](api.md) lists exact limits and [operational guidance](operations.md)
covers export and retirement.

## Policy and lifecycle methods

Read `CryptoPolicy` before using `SetCryptoPolicy`. Separate password
recipients use `EncryptPassphrase` and `DecryptPassphrase` on a mount
where the operator explicitly enabled that feature. Use `StageKeyring`
to populate a named ring's pending list and `MembershipChanges` for its
recent recipient history.

`Inventory` follows all pages. Use `InventoryPage` for bounded reads,
`LookupFingerprint` for a full current fingerprint, and `Rebuild` for an
administrative migration page. Use `IdentityStatus` with `RevokeIdentityID`,
`ExpireSubkey`, `RevokeSubkey` and `ConfigureRotation` for targeted changes.
See the [identity and subkey guide](lifecycle.md) for the timing rules.

In v0.4 the SDK exposes `RecoveryOnlyProfiles` on `CryptoPolicy` and
`Capabilities`. `SetCryptoPolicy` rejects a nil list. An explicit
`[]string{}` requests a policy exception for every profile, subject to the
remaining controls. Preserve the current values unless intentionally
changing them. The file client checks `Key.RecoveryOnly` before encrypting
and checks the full metadata, including `PolicyRevision`, before publishing.
Upgrade the file client together with the plugin.

## Go client failover handling

Use a dedicated API configuration for a stable HTTPS ingress that resumes
forwarding after an election. Configure TLS and trusted addresses first.
This is opt-in. For the file CLI, add `-failover` to `encrypt-file`
to cover metadata and public-certificate reads. Existing constructors
and the CLI without the flag keep their normal Vault API settings.

```go
cfg := api.DefaultConfig()
if cfg.Error != nil {
    return cfg.Error
}
if err := client.ConfigureFailover(cfg, "pgp"); err != nil {
    return err
}
v, err := api.NewClient(cfg)
if err != nil {
    return err
}
// Supply the application identity using your usual Vault authentication.
pgp, err := client.New(v, "pgp")
if err != nil {
    return err
}
ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
defer cancel()
ciphertext, err := pgp.Encrypt(ctx, "partner", plaintext)
```

This replaces Vault API retries and redirects on that configuration. Use
the same mount for both calls. The SDK retries at the original endpoint
for a 307 or either exact leadership-gap response measured in the
[election drill](soak-failover.md). It ignores redirect destinations.
Ten retries add at most 7.5 seconds of randomized waiting. The caller's
deadline includes network and processing time. A final redirect returns
`client.ErrRedirect`. Track retry counts and tail latency at the transport
or ingress even when all application calls ultimately succeed.

Eligible requests are unwrapped key metadata and public certificate reads
and replayable single-payload PUTs for encrypt, decrypt, sign, verify,
their supported keyring forms, sign-encrypt and decrypt-verify. There is
no replay for batch, recovery, mutation, private export, response wrapping,
unknown errors, transport failures or other mounts. Configure a separate
client for any other retry policy. A later attempt may see a changed key,
role or policy. Use the original single attempt when an application cannot
accept that change. No retry policy provides exactly-once processing.

A permanently unavailable listener or a standby configured to redirect
every request needs working ingress routing. The SDK never discovers or
switches destinations. Use an active-only load balancer with the
[Vault health endpoint](https://developer.hashicorp.com/vault/api-docs/system/health)
and include a deadline in the application.
