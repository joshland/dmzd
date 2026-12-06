# dmzd Terraform plan

Written by `dmzd-webbs terraform` for: hosta, hostb. webbs only wrote these files; it did not run Terraform and it holds no token or secret value.

## Order

1. **Bootstrap** each node first, as the dmzd documentation says (`dmzd-webbs`, then `sudo dmzd-webbs install FILE`, the takeover and `sudo dmzctl host confirm`), so the box answers and has an API.
2. **Mint a token** on each node (the secret is printed once; webbs never shows or stores a token):

       sudo dmzd token create terraform apply

   Put it in `terraform.tfvars` (copy `terraform.tfvars.example`; mode 0600).
3. Run Terraform **on the node**, over its unix socket, until the API listener is reachable from outside (Q-API-1). It needs Terraform 1.11 or newer, or OpenTofu, and the `firewallers/dmz` provider.

       terraform init
       terraform plan
       terraform apply

`plan` validates each document on its box and lists the errors. `apply` applies the document, checks the box still answers and confirms.

## The confirm window and rollback

`window_minutes` (default 5): the box rolls back to its previous configuration unless the apply is confirmed in time. If an apply is not confirmed, wait for the window to run out and the box returns by itself.

## Changes made on a box

A document edited on a box shows up as a change in the next `terraform plan`. After the first apply the box is **Terraform-managed** until you run `dmzctl unmanage` on that node.

## Secrets

`secrets.tf` has one `dmz_secret` per name; fill `secrets.env` (every variable, empty; `set -a; . ./secrets.env; set +a` before `terraform apply`), set `secret_*` in `terraform.tfvars`, or set a value by hand on the node:

- `ha.auth_pass_file` (VRRP password of the HA pair (at most 8 characters)): `sudo dmzctl secret set /etc/dmz/ha/vrrp.secret`
- `ha.sync_key_file` (HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret)): `sudo dmzctl secret set /etc/dmz/ha/sync.key`

## More nodes

Add a field node as `main.tf` shows (commented example): a provider alias, a `dmz_config`, a `nodes/<name>.yml`, and its variables.
