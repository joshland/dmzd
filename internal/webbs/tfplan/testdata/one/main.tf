# Written by dmzd-webbs (R-WEB-62). Deploys the reviewed gateway.yml of each node with the dmz provider.
# Run Terraform ON the node over its unix socket (the default endpoint) until the API listener is reachable from outside (Q-API-1).

terraform {
  required_providers {
    dmz = { source = "firewallers/dmz" }
  }
}

provider "dmz" {
  alias       = "edge1"
  endpoint    = var.edge1_endpoint
  token       = var.edge1_token
  cert_sha256 = var.edge1_cert_sha256
}

resource "dmz_config" "edge1" {
  provider       = dmz.edge1
  document       = file("${path.module}/nodes/edge1.yml")
  window_minutes = var.window_minutes
}

data "dmz_status" "edge1" {
  provider   = dmz.edge1
  depends_on = [dmz_config.edge1]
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

output "edge1_version" {
  value = data.dmz_status.edge1.version
}
