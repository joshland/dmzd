# One dmz_secret per secret the configuration names (write-only value, Terraform 1.11 or newer). Only names are here; the values come from variables.

resource "dmz_secret" "hosta_ha_auth_pass_file" {
  provider = dmz.hosta
  key      = "ha.auth_pass_file"
  value    = var.secret_ha_auth_pass_file
  # VRRP password of the HA pair (at most 8 characters) (/etc/dmz/ha/vrrp.secret)
}

resource "dmz_secret" "hosta_ha_sync_key_file" {
  provider = dmz.hosta
  key      = "ha.sync_key_file"
  value    = var.secret_ha_sync_key_file
  # HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret) (/etc/dmz/ha/sync.key)
}

resource "dmz_secret" "hostb_ha_auth_pass_file" {
  provider = dmz.hostb
  key      = "ha.auth_pass_file"
  value    = var.secret_ha_auth_pass_file
  # VRRP password of the HA pair (at most 8 characters) (/etc/dmz/ha/vrrp.secret)
}

resource "dmz_secret" "hostb_ha_sync_key_file" {
  provider = dmz.hostb
  key      = "ha.sync_key_file"
  value    = var.secret_ha_sync_key_file
  # HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret) (/etc/dmz/ha/sync.key)
}
