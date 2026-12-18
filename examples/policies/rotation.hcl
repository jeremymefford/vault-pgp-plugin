path "pgp/keys/finance" {
  capabilities = ["read"]
}
path "pgp/keys/finance/rotate" {
  capabilities = ["update"]
}
path "pgp/keys/finance/config" {
  capabilities = ["update"]
}
