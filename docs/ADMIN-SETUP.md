# Admin setup: from a bare box to Terraform-ready

Requirements: R-WEB-61, R-WEB-64 ([webbs](spec/webbs.md)), R-CLI-52 to R-CLI-64 ([cli](spec/cli.md)); contract [bootstrap-handoff](contracts/bootstrap-handoff.md).
Every command below exists; anything that does not yet is marked *planned*.

## 1. Read the box (optional)

On the bare box, as root at the console: `dmzctl probe enable` creates the read-only `probe` login (one public key, a forced command, no shell).
From the workstation, `ssh probe@BOX` returns the hardware and NIC facts as one JSON object (`dmzctl host probe` is the command behind it).
`dmzctl probe disable` removes the login. The workstation button *Connect to a node* in webbs is *planned*.

## 2. Reach the box: two routes

Both end in the same bootstrap document and the same check.

- **Installer dialog at the console.** `dmzctl installer enable` (root, bare box only), log in as `installer`, run `dmzctl installer dialog [--out FILE]`.
  It asks for the NICs, addresses, host name and, for a pair, the HA link, then writes the bootstrap `gateway.yml`.
  `dmzctl installer disable` removes the account.
- **webbs mode with a browser.** On the node, `dmzctl webbs on --listen ADDR[:PORT] [--for DURATION]`, then open `https://ADDR:PORT` from the
  workstation; the login code is on the console MOTD. `dmzctl webbs status` and `dmzctl webbs off` end it. On a workstation, `dmzd-webbs` runs the
  same flow without a node (steps: device, import, walk, review).

## 3. The bootstrap document

The minimal `gateway.yml`: links, addresses, host name, the HA block of a pair, and the `api` service in `lan_to_local`. It carries none of the migrated
policy (no DHCP, DNS, rules, VPN); Terraform carries that afterwards. The review page (step 4) offers it as a download under *Bootstrap document for
the box*; the installer dialog writes it directly. Place it on the box with `sudo dmzd-webbs install`.

## 4. Takeover and confirm

`dmzctl host takeover` hands the interfaces to dmzd under a dead-man timer (a detached run; the box rolls back by itself if you do not confirm).
Check with `dmzctl host status`, keep it with `dmzctl host confirm`, undo it at once with `dmzctl host rollback`. A rollback restores the live
addresses the takeover saved (R-CLI-64).

## 5. Terraform-ready

`dmzctl host check --tf-ready` (run it on each node of a pair) prints one OK or FIX line per item: management address, the `api` rule, the listener,
the certificate fingerprint, a token of scope `apply`, `dmzd` running, the takeover confirmed, and for a pair the HA link. Exit 0 only when all are OK.
Mint the token on the node: `dmzd token create terraform apply`; put it into `terraform.tfvars` yourself. webbs never sees a token.

## 6. Adopt: the Terraform plan

On the review page, *Write a Terraform plan* (or `dmzd-webbs terraform [--dir DIR] FILE [FILE]`) writes `~/.dmzd/terraform/` of the operating user:
`main.tf`, `nodes/<name>.yml`, `secrets.tf`, `variables.tf`, `terraform.tfvars.example`, `README.md`. Then `cd` there and run
`terraform init`, `terraform plan`, `terraform apply`. webbs only writes files and never runs Terraform. Open secrets are set on the node with
`sudo dmzctl secret set PATH`. The first apply marks the box Terraform-managed; `dmzctl install|apply|restore` and webbs then refuse. The way back is
`dmzctl unmanage`, on the node.

## 7. The local-managed route

A box that never adopts Terraform stays local-managed: edit `gateway.yml`, `dmzctl validate`, `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm`.

## 8. Recovery

- `dmzctl backup create|list|show|prune` and `dmzctl restore [POINT]` (restore points, applied under the rollback window).
- `dmzctl host rollback` undoes a waiting takeover.
- `dmzctl emergency listen-on --from CIDR` opens a bounded API listener for one source network when the management path is gone; `dmzctl emergency off`
  closes it.

## 9. The login message

`dmzctl motd` renders the console login message: the state of the box, the applied configuration time, a drift warning when `gateway.yml` changed since
the last apply (or, on a Terraform-managed box, that the node is not the place to edit), and, while webbs mode is on, the webbs code and the pairing
code on separate lines. `dmzctl doctor` carries the same check as a warning.
