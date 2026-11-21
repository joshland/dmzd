# One dmz_secret per secret the configuration names (write-only value, Terraform 1.11 or newer). Only names are here; the values come from variables.

resource "dmz_secret" "edge1_wan_ipv6_tunnel_update_password_file" {
  provider = dmz.edge1
  key      = "wan.ipv6.tunnel.update.password_file"
  value    = var.secret_wan_ipv6_tunnel_update_password_file
  # password of the 6in4 tunnel broker's update API (/etc/dmz/he/update.secret)
}
