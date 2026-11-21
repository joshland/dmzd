# Written by dmzd-webbs (R-WEB-62). Deploys the reviewed gateway.yml of each node with the dmz provider.
# Run Terraform ON the node over its unix socket (the default endpoint) until the API listener is reachable from outside (Q-API-1).

terraform {
  required_providers {
    dmz = { source = "firewallers/dmz" }
  }
}

provider "dmz" {
  alias       = "hosta"
  endpoint    = var.hosta_endpoint
  token       = var.hosta_token
  cert_sha256 = var.hosta_cert_sha256
}

resource "dmz_config" "hosta" {
  provider       = dmz.hosta
  document       = file("${path.module}/nodes/hosta.yml")
  window_minutes = var.window_minutes
}

data "dmz_status" "hosta" {
  provider   = dmz.hosta
  depends_on = [dmz_config.hosta]
}

provider "dmz" {
  alias       = "hostb"
  endpoint    = var.hostb_endpoint
  token       = var.hostb_token
  cert_sha256 = var.hostb_cert_sha256
}

resource "dmz_config" "hostb" {
  provider       = dmz.hostb
  document       = file("${path.module}/nodes/hostb.yml")
  window_minutes = var.window_minutes
}

data "dmz_status" "hostb" {
  provider   = dmz.hostb
  depends_on = [dmz_config.hostb]
}

# A field node is one more provider alias, one dmz_config and one nodes/<name>.yml, as above. Example, left commented out:
#
# provider "dmz" {
#   alias       = "site-a"
#   endpoint    = var.site_a_endpoint
#   token       = var.site_a_token
#   cert_sha256 = var.site_a_cert_sha256
# }
#
# resource "dmz_config" "site-a" {
#   provider       = dmz.site-a
#   document       = file("${path.module}/nodes/site-a.yml")
#   window_minutes = var.window_minutes
# }

output "hosta_version" {
  value = data.dmz_status.hosta.version
}

output "hostb_version" {
  value = data.dmz_status.hostb.version
}
