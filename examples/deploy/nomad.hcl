# Merge these blocks into the existing Vault group and task.
group "vault" {
  volume "pgp-plugins" {
    type      = "host"
    source    = "pgp-plugins"
    read_only = true
  }

  task "vault" {
    volume_mount {
      volume      = "pgp-plugins"
      destination = "/vault/pgp-plugins"
      read_only   = true
    }
  }
}
