# Admin setup: from a bare box to Terraform-ready

For a first field unit (a single box), follow [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md); this page is background.

Requirements: R-WEB-56 to R-WEB-58, R-WEB-61, R-WEB-64 ([webbs](../spec/webbs.md)), R-CLI-52 to R-CLI-64 ([cli](../spec/cli.md)); contract [bootstrap-handoff](../contracts/bootstrap-handoff.md).
What to run and what to save when a step goes wrong: [FIELD-TEST.md](../admin/FIELD-TEST.md). Every command below exists; anything that does not yet is marked *planned*.

## Where webbs runs, and where the flow ends: the targets

`dmzd-webbs` runs in two places. The four steps (device, import, walk, review), the editors, the importer and the validator are the same in both; what differs is
what the session can *do* at the end. That is its **target**. The page and the console offer only what the session's targets can do.

| Target | What it is | What it can do | What it never does |
|---|---|---|---|
| **node** | webbs running on a dmzd box (`dmzd-webbs`, or started by `dmzctl webbs on`) | place the reviewed `dmzd.yml` with `sudo dmzd-webbs install`, then offer the takeover | write a Terraform plan on its own; reach another box |
| **device** | a box read from the workstation through its `probe` login | read CPU, memory, storage and the NICs (name, MAC, link, speed, driver, addresses) of a bare box, to fill step 1's NIC lists | change anything on it (the login is read only; it cannot even ping) |
| **terraform** | a plan folder on the workstation | write `main.tf`, `nodes/<name>.yml`, `secrets.tf`, `variables.tf`, `terraform.tfvars.example`, `README.md` | run Terraform, show a token, or write a secret value |

**On a node** the session has the node target. **On a workstation** (`dmzd-webbs --workstation`, no privilege, no dmzd daemon, no firewall rule) it has the
device and terraform targets: it listens on a unix socket (`$XDG_RUNTIME_DIR/dmzd-webbs.sock`, else `~/.dmzd/webbs.sock`; the socket mode is 0600 and its
folder 0700) and on the loopback address `127.0.0.1:8444` for a browser, with the usual one-time login code. It holds no node: the file is yours to place or to hand to Terraform.
Install it from the `dmzd-admin` package (Arch; it ships `dmzd-webbs` and `dmzctl` with no daemon or unit).

To read a bare box from the workstation: on the box, as root at the console, `dmzctl probe enable --key FILE` (one public key); then in the step-1 page press
*Connect to a node*, give host and port and the key (or use the ssh agent). webbs shows the host key fingerprint and writes nothing until you confirm it
(into `~/.dmzd/known_hosts`); a changed key is an error until you confirm again. The facts replace the step-1 NIC list.

Gaps, so you are not surprised: in the current build the *install* and *plan* endings are the review page's own buttons and the `dmzd-webbs install` and `dmzd-webbs terraform`
commands (R-WEB-50, R-WEB-62), not yet routed through the target objects (R-WEB-57); the ping check of R-WEB-51 needs the node (the probe login cannot ping), so on a
workstation it warns that the address was not checked. Both are named in the spec.

## 1. Read the box (optional)

On the bare box, as root at the console: `dmzctl probe enable` creates the read-only `probe` login (one public key, a forced command, no shell).
From the workstation, `ssh probe@BOX` returns the hardware and NIC facts as one JSON object (`dmzctl host probe` is the command behind it).
`dmzctl probe disable` removes the login. In workstation mode (below) the *Connect to a node* button does the same read for you.

## 2. Reach the box: two routes

Both end in the same bootstrap document and the same check.

- **Installer dialog at the console.** **Nothing creates the `installer` account by itself** (not the package, not the first boot): as root at the console, on a box with no `dmzd.yml`, run `dmzctl installer enable` (default password `dmzd`, console only, it expires by itself; `--for` sets the window). Then log in as `installer` on the console: its shell starts the dialog (`dmzctl installer dialog [--out FILE]`). The package's post-install message, `dmzctl help bootstrap` and the console login message name the command.
  It asks for the NICs, addresses, host name and, for a pair, the HA link, then writes the bootstrap pair, `node.yml` (host name, NICs, HA role) and a minimal `dmzd.yml`.
  `dmzctl installer disable` removes the account.
- **webbs mode with a browser.** On the node, `dmzctl webbs on --listen ADDR[:PORT] [--for DURATION]`, then open `https://ADDR:PORT` from the
  workstation; the login code is on the console MOTD. `dmzctl webbs status` and `dmzctl webbs off` end it. On a workstation, `dmzd-webbs --workstation` runs the
  same flow without a node (steps: device, import, walk, review); on its default loopback address your own account opens the page without a
  login code, and another account on the machine still needs the code it prints (R-WEB-74).
  On the workstation the Zones page takes the **device name** of each NIC on the node (`ens18`, suggested; the node's real names once it is
  connected), for the WAN, every zone and the HA link: no MAC is typed or copied. On the node `dmzctl config import FILE` or
  `dmzctl host takeover` binds each name to its NIC's MAC. `dmzctl ifconfig` shows the node's devices in one table;
  `dmzctl ifconfig adopt ens18 lan` moves a role to a device and `dmzctl ifconfig takeover ens18` gives it its role's name (R-CLI-116).
  A device that needs addresses but no role (a storage or management network the box only reaches out to) gets them from
  `dmzctl ifconfig set ens21 10.20.0.1/24` on a managed node: the firewall admits nothing from it (R-CLI-117, R-NET-17, R-FW-51;
  docs/snippets/node-interfaces.yml).

## 3. The bootstrap document

The minimal pair: `node.yml` holds the links, addresses, host name and the HA block of a pair; `dmzd.yml` holds the `api` service in `lan_to_local`. It carries none of the migrated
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

A box that never adopts Terraform stays local-managed: edit `dmzd.yml`, `dmzctl validate`, `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm`. Adding an interface, a zone or a static route, and opening more of the box to its LAN, are in [HOWTO-NETWORK.md](../admin/HOWTO-NETWORK.md).

## 8. Recovery

- `dmzctl backup create|list|show|prune` and `dmzctl restore [POINT]` (restore points, applied under the rollback window).
- `dmzctl host rollback` undoes a waiting takeover.
- `dmzctl ha convert --shape vip|shared` writes the two files of an A/B pair from a standalone configuration; the procedure is [HA-CONVERT.md](HA-CONVERT.md) (R-CLI-66).
- `dmzctl emergency listen-on INTERFACE` opens a bounded API listener on the interface's private address for all of RFC1918 when the management path is
  gone (`--address` and `--from` for a public address or a WAN-side interface); `dmzctl emergency off` closes it.

## 9. The login message

`dmzctl motd` renders the console login message: the state of the box, the applied configuration time, a drift warning when `dmzd.yml` changed since
the last apply (or, on a Terraform-managed box, that the node is not the place to edit), and, while webbs mode is on, the webbs code and the pairing
code on separate lines. `dmzctl doctor` carries the same check as a warning.
