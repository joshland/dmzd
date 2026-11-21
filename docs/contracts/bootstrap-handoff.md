# Contract: from a bare box to a Terraform-managed or local-managed node

**Status:** built, with named gaps (2026-11-21): the probe, the installer and probe accounts, the bootstrap document, `--tf-ready`, the Terraform marker and plan writer, the detached takeover and rollback are built and unit-tested with fakes; nothing has run on a real box. The gaps are in each requirement. Component specs: [../spec/webbs.md](../spec/webbs.md) R-WEB-46 to R-WEB-64, [../spec/cli.md](../spec/cli.md) R-CLI-53 to R-CLI-64, [../spec/security.md](../spec/security.md) R-SEC-44. Decisions: [Q-WEB-7](../decision/Q-WEB-7.md), [Q-WEB-8](../decision/Q-WEB-8.md), [Q-WEB-9](../decision/Q-WEB-9.md), [Q-CLI-15](../decision/Q-CLI-15.md); [Q-WEB-10](../decision/Q-WEB-10.md).

## 1. Parties and direction

| Party | Role |
|---|---|
| the **admin** | decides the device, the route (local or Terraform) and runs the console steps |
| **dmzd-webbs**, on the node or on a workstation | the flow, the importer, the validator; writes files; never takes a secret or a token |
| the **node**: the `installer` and `probe` accounts, `dmzctl`, `dmzd` | the bare box becoming a dmzd node |
| **Terraform** (`dmz_config`, `dmz_secret`) | owns a node's configuration once adopted |

Direction: workstation → node for facts (`probe`, read only); admin → node's console for the first configuration; workstation (Terraform) → node's API listener for every push after the box is Terraform-ready.

## 2. Transport and authority

- **Facts:** ssh as `probe`, a forced command, key only; the output is one JSON object (R-WEB-58). Nothing else can be read or written through it.
- **First configuration:** the console, as `installer` (console only, R-SEC-44), through the installer dialog or webbs mode on the node (R-WEB-59, R-WEB-60, R-WEB-64). The document is placed by `sudo dmzd-webbs install` (R-WEB-8), a fixed sudoers command.
- **After Terraform-ready:** HTTPS to the API listener (R-API-3), bearer token of scope `apply`, certificate pinned by fingerprint. The token is minted by the admin on the node (`dmzd token create terraform`) and put into `terraform.tfvars` by the admin; webbs never carries it.
- **Authority over the document:** exactly one owner. A box is **local-managed** (the node's `gateway.yml`, changed with `dmzctl`) or **Terraform-managed** (`managed_by: terraform`, R-CLI-57). The mark is written by the first `dmz_config` apply and removed only by `dmzctl unmanage` on the node.

## 3. Messages

**Probe result** (`v: 1`): `{"v":1,"cpu":{"model","count"},"mem_mb","storage":[{"dev","size_gb","free_gb"}],"nics":[{"name","mac","link","speed_mbps","driver","ipv4":[],"ipv6":[]}],"kernel","dmzd":<version>,"accounts":{"installer":bool,"probe":bool}}`. No hostnames of other machines, no configuration, no secret.

**Bootstrap document:** a `gateway.yml` (schema 2) with interfaces, addresses, `hostname`, for a pair the `ha` block with its link, the `api` service in `lan_to_local` and the `serve --listen` address; it validates with the core validator and holds no secret (R-WEB-61).

**Terraform-ready report** (`dmzctl host check --tf-ready`, R-CLI-62): one line per item (reachable from the workstation's network, `api` rule rendered, listener up, fingerprint, apply-scope token present, `dmzd` running, takeover confirmed, pair link up), each OK or FIX with the command; exit 0 only when all are OK.

**Terraform plan directory** (R-WEB-62): one `dmz_config` per node, `dmz_secret` resources with names only, `variables.tf`, `terraform.tfvars.example`, `README.md`; no secret value and no token in any file.

## 4. Semantics

- The order is fixed: facts, first configuration, takeover (detached, R-CLI-54), confirm, Terraform-ready, adoption. A step that fails stops the order and leaves the box as it was (rollback, R-CLI-53, R-CLI-64).
- Adoption is one-way for the document: after the mark, `dmzctl install|edit|apply|restore` and webbs refuse; the way back is `dmzctl unmanage`.
- A box that never adopts Terraform stays local-managed; restore points (R-CLI-55) are its recovery. A Terraform-managed box's recovery is Terraform state; `host rollback` of a failed takeover and `emergency listen-on` stay allowed.
- A second probe, a repeated install of the same file and a repeated `--tf-ready` change nothing.

## 5. Failure behaviour

- **Probe cannot connect or the host key changed:** the workstation says which, writes nothing and does not continue; a changed key is an error until the admin confirms.
- **The takeover fails or is not confirmed:** the rollback runs (now with `host rollback`, or by the timer) and restores the live addresses; the status file says what happened.
- **The box is Terraform-ready on paper but the workstation cannot reach it:** `dmzctl emergency listen-on` (contract [emergency-listener](emergency-listener.md)) gives a bounded way in.
- **Terraform and the file disagree:** the next plan shows the difference; there is no automatic repair on the node.

## 6. Versioning

The probe result and the report carry `v`; a workstation that sees a higher `v` than it knows says so and uses the fields it knows.

## 7. Tests

Planned: a probe that returns only the fields above and refuses every other command; the sudoers list of `installer` is exactly the documented one; a bare-box walk (installer dialog, bootstrap document validates, takeover, confirm, `--tf-ready` OK); refusal of `install|edit|apply|restore` on a marked box; rollback restores the saved addresses; a generated plan applied with OpenTofu against a bootstrapped node (NEXT-RELEASE section 11).
