# Stages public certificates in pending or revoked state only.
path "pgp/import/keyring" {
  capabilities = ["update"]
}
