# terraform-provider-dmz

Terraform provider for [dmzd](../README.md). It manages the gateway document of a box through the management API (`dmzd serve`).

```hcl
terraform {
  required_providers { dmz = { source = "firewallers/dmz" } }
}

provider "dmz" {
  endpoint    = "https://192.168.1.1:8443"   # or "unix:///run/dmz/dmzd.sock" on the box itself
  token       = var.dmz_token                # dmzd token create terraform apply
  cert_sha256 = var.dmz_cert_sha256          # sha256 of /etc/dmz/api.crt (the certificate is self-signed)
}

resource "dmz_config" "gw" {
  document       = file("gateway.yml")
  window_minutes = 5                         # the box rolls back unless the apply is confirmed in time
}
```

- `terraform plan` validates the document on the box and shows its error list.
- `terraform apply` plans on the box, applies the document with that plan's hash (a changed box is refused), checks the box still answers and confirms.
- A document edited on the box shows up as a change in the next plan.
- `terraform destroy` forgets the resource; the box keeps its configuration.

Per-object resources (a port forward, a VPN peer, a DHCP reservation) follow the schema v2 restructure (docs/design/overlay-api-v2.md S5): the API then has per-object endpoints and
this provider is generated from its OpenAPI document.
