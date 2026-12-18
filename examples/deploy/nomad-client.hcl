# Merge into the client block on each eligible Nomad client.
client {
  host_volume "pgp-plugins" {
    path      = "/opt/vault/pgp-plugins"
    read_only = true
  }
}
