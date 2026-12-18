# Map: dmzctl and the daemon

Two pages: what `dmzctl` can do (generated from the 1.40.69 binary, `dmzctl <group> --help` has the options), and what runs on a dmzd box and listens where.
Experimental (not yet proven on a rig or in the field; not part of the field runbook): webbs workstation mode, the installer and probe logins, the emergency listener and Terraform (`terraform-provider-dmz`, `unmanage`, `--tf-ready`). `dmz-mcp` over a scoped SSH key is proven on the local KVM bed (V7), not yet in the field. The field path is [FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md); the everyday changes are [FIELD-OPERATIONS.md](FIELD-OPERATIONS.md).

Requirement ids are in [spec/](../spec/); the first-time path is [ADMIN-SETUP.md](../install/ADMIN-SETUP.md). Changing a running box (interfaces, zones, routes, access to the box): [HOWTO-NETWORK.md](HOWTO-NETWORK.md). Networks behind a router, masquerade, BGP, SNAT and DHCP helpers: [HOWTO-ROUTED-NETWORKS.md](HOWTO-ROUTED-NETWORKS.md). Testing a unit and what to capture: [FIELD-TEST.md](FIELD-TEST.md).

## 1. dmzctl

```
dmzctl [-c FILE] [--host [USER@]HOST[:PORT]] [--identity FILE] <command> ...
```

`-c` is the `dmzd.yml` (default `$DMZ_CONFIG` or `/etc/dmz/dmzd.yml`). `--host` runs the command against the dmzd on another machine over ssh
([REMOTE.md](REMOTE.md)). Only `validate`, `plan`, `apply`, `confirm`, `rollback`, `status`, `converged`, `doctor`, `config` and `secret set` have a remote form; every other
command works on the machine's own files or system and is run on the box (`--host` refuses it). The installer, probe, emergency, host and unmanage commands are root, on the console. `--help` works at every level.

`dmzctl`, `dmzctl -h` and `dmzctl help` print the short help: one screen with the main commands by task; `dmzctl help advanced` lists the others and `dmzctl help --all` every command with the global options (R-CLI-90). A mistyped command or option gets the near match (`dmzctl: unknown command "confimr". Did you mean "confirm"?`, R-CLI-88), not the list. **Root** (R-CLI-89): a command that needs root, run without it, stops at once with `dmzctl <command> needs root: run sudo dmzctl ...`. Without root you can still run `help`, `completion`, `motd`, `secret generate`/`set` (to a path you name), `migrate opnsense` (without `--import-secrets`), `setup -- --output FILE` or `-- --dry-run`, and the readers of a file you can read: `validate`, `features`, `diagram`, `migrate check --no-live`, `migrate upgrade`, `migrate scrub`, `secret check`, `ha convert`, `ha plan`, `addr list`, `fw forward list`, `fw snat list`, `dns override list`. `status` runs without root and says that its view is partial. With `--host` the local user needs no root.

Shell completion: `source <(dmzctl completion bash)`; the packages install it. It is generated from the live command tree, so it lists every command in the tables below (the `completion` subcommand included); `dmzd`, `dmz-client`, `dmzd-webbs` and the other programs have the same `completion bash` subcommand (`dmz-setup --completion bash`).

### Configure and apply

| Command | What it does |
|---|---|
| `validate [--peer PEER]` | validate `dmzd.yml` (and the pair's shared keys against the peer's) |
| `apply [--check] [--tags ...] [--window MIN] [--confirm-now]` | render and apply; arms a rollback timer, `--check` changes nothing |
| `confirm` / `rollback` | keep, or undo, the apply that waits (`rollback` needs `--host`) |
| `converged` | has the node settled: nothing waits, the plan is empty, HA is up (exit 0 or 1 with reasons) |
| `plan` / `config` | the change plan against a remote host / print the remote config (both need `--host`) |
| `setup` | build a `dmzd.yml` interactively (`dmz-setup`) |
| `diagram` | architecture diagram of the config |
| `features` | features the config uses and does not use yet |
| `addr list\|add\|rm` | secondary and shared addresses by zone |
| `secret generate\|set\|check\|migrate` | secret files; never shows content (`secrets migrate` is run by the package) |

### Look at the running box

| Command | What it does |
|---|---|
| `status` | one-screen overview: links, services, HA, VPN |
| `status lldp` | the switch and port each link is connected to, as networkd hears them by LLDP (read only; needs `LLDP=` on the link) |
| `doctor` | baseline checks of the node and its pair; alerts on defects; also warns on the installer/probe accounts, an open emergency listener, a released box and a changed `dmzd.yml` |
| `test` | check that the box does what the config says (read-only, no third-party traffic) |
| `diag [--anonymize]` | hardware and runtime detail in one archive |
| `conn list\|top\|watch\|stats\|kill\|drops` | connection tracking: entries, busiest talkers, live events, table fill, delete, recent denied connections |
| `fw show\|counters\|snat\|forward` | the loaded nft ruleset, per-rule counters, outbound source pinning, WAN port forwards |
| `dns reload\|leases\|status\|reconcile\|override\|history\|top\|stats\|flush` | the resolver: live host and zone overrides, lease names, history, counters, cache |
| `dhcp status\|leases\|history\|release\|reserve` | Kea: pools, leases, events, static reservations |
| `routing status` | OSPF neighbours, BGP sessions and routes of BIRD |
| `shaping status\|sample` | WAN CAKE shaping state |
| `monitor status\|on\|off` | conntrack accounting and timestamps (`--for 2h` reverts by itself) |
| `expire list\|run` | the pending self-reverting switches |

### Pair, VPN and IPv6

| Command | What it does |
|---|---|
| `ha status\|history\|failover\|takeback\|rate-reset\|resync\|maintenance\|pair\|sync\|convert` | the A/B pair: role and VRRP state, move the role, maintenance mode, the state-sync resync (R-HA-35), link-local pairing, peer sync, `convert` (experimental): a standalone file to the two files of a pair ([HA-CONVERT.md](../install/HA-CONVERT.md)) |
| `vpn status\|init\|ns\|ping\|trace\|request\|client\|site\|policy\|key\|access\|explain\|map` | WireGuard namespaces, road-warrior clients, site-to-site peers, policy, keys, who-can-reach-what |
| `ipv6 tunnel` | 6in4 tunnel status and broker update |

### Bring a box into service, and get back out

| Command | What it does |
|---|---|
| `takeover` | the first command on a new box (R-CLI-70 to R-CLI-72): `--wan NIC --lan NIC --address CIDR` (the WAN is asked at a terminal; the default-route NIC is only the suggestion), writes `node.yml` and a minimal `dmzd.yml`, takes over, verifies and confirms by itself, starts dmzd and provisioning; `--dry-run`, `--replace`, `--no-auto-confirm`, `--window`, `--keep` |
| `host check [--tf-ready]` | what stands in the way of dmzd; `--tf-ready` (experimental): is the box ready for Terraform |
| `host adopt` | draft a `dmzd.yml` from the running network |
| `host takeover` / `status` / `confirm` / `rollback` | hand the interfaces to dmzd under a dead-man timer (a detached run), stopping the services that compete (DNS, DHCP, NTP, firewall, routing; `--keep UNIT`); read its state; keep it; undo it now |
| `host probe` | (experimental) this box's hardware and NIC facts as JSON (the forced command of the probe login) |
| `bootstrap [rollback]` | prepare one node, or a pair, for the first apply (idempotent); `bootstrap rollback` undoes a waiting takeover |
| `installer enable\|disable\|status\|shell\|dialog` | (experimental) the console-only installer account and its network dialog (bare box only) |
| `probe enable\|disable\|status` | (experimental) the read-only ssh login that returns the box's facts |
| `provision start\|status\|off\|terraform` | (experimental) bootstrap provisioning after the takeover: sshd, webbs on the management address with its firewall opening, the installer account, for a window; `status` prints the URL, codes, ssh fingerprints and API pin; `terraform` makes the apply token and the bootstrap document |
| `webbs on\|off\|status` | (experimental) webbs mode: the browser bootstrap on this box, with its login and pairing codes in the MOTD |
| `migrate opnsense\|upgrade\|scrub` | OPNsense/pfSense `config.xml` to `dmzd.yml` and a report; rewrite schema v1 as v2; a copy of an export without secrets, certificates or identifying details, to share ([SHARE-EXPORT.md](SHARE-EXPORT.md)) |
| `unmanage` | (experimental) release the box from Terraform (root, on the node) |

### Recovery and emergency

| Command | What it does |
|---|---|
| `change [FILE] [--check] [--window MIN] [--yes]`, `change keep` | validate, apply under the rollback window, then ask "Keep this change?" (R-CLI-91); `apply`/`confirm` stay as aliases |
| `change FILE --stage`, `change`, `change --discard` | keep a validated file as a draft and apply nothing; apply the draft as one plan; drop it (R-CLI-96) |
| `undo`, `undo list`, `undo to POINT` | roll back the change that waits, or go back to the last good point, then "Keep this change?" (R-CLI-92) |
| `change zone add NAME --address CIDR (--nic MAC-or-IFNAME \| --vlan ID --on LINK)` | a new LAN zone on a NIC (by interface name, no MAC typed) or a VLAN, DHCP .100-.199 by default (R-CLI-94) |
| `change forward add PROTO/PORT HOST[:PORT]`, `change forward rm PROTO/PORT` | WAN port forwards by `tcp/443`, `tcp+udp/53`, `tcp/8000-8010` (R-CLI-95); the flag form still works |
| `backup create\|list\|show\|prune` | restore points: taken automatically before install, apply, takeover, upgrade and at every confirm |
| `restore [POINT\|--last-good]` | validate a point, show what changes, apply it under the rollback window (refused on a Terraform-managed box) |
| `emergency listen-on\|off\|status` | (experimental) a temporary API listener for one source network, with a one-time token, expiring by itself |
| `journal on\|off\|status\|show` | the operations journal: every dmzd command and what it ran, one JSON line each in `/var/log/dmz/journal/` (off by default; for field debugging, R-LOG-12) |
| `help [advanced\|bootstrap\|dr\|emergency]`, `help --all` / `motd` | the short help, the other commands, every command, built-in topics; the short console login message |
| `completion bash` | the bash completion script of this tree: `source <(dmzctl completion bash)` |

## 2. The daemon and what listens

A dmzd box is the daemon plus the services it renders and supervises. `dmzd` itself is `dmzd serve` (systemd unit `dmzd.service`); its other subcommands are
`render`, `token`, `proxy` (the forced command of a remote `dmzctl --host`), `dns-names` and `dns-hook`.

### Processes

| Process | Purpose |
|---|---|
| `dmzd serve` | the management API: plan, apply with the rollback timer, confirm, restore points, status, secrets, the emergency listener; expires self-reverting switches |
| `dmzd dns-names` | the lease-names daemon: keeps DNS names for DHCP leases (fed by the Kea hook) |
| `kea-dhcp4` | DHCPv4 server (raw sockets) |
| `dnsdist` + `kresd` (knot-resolver) | the DNS front (port 53) and the caching resolver behind it |
| `chrony` | time; NTP server for the LAN zones |
| `bird` | BGP/OSPF when routing is configured |
| `keepalived`, `conntrackd`, `dmz-ha-guard` | an HA pair: VRRP, connection-state sync, the guard that decides FAULT/MASTER |
| WireGuard in namespaces (`dmz-vpn`) | tunnels, road warriors, site-to-site |
| `dmzd-webbs` | only in webbs mode or on a workstation: the browser/console bootstrap |

### Ports

| Port | Who | Purpose | Reachable from |
|---|---|---|---|
| unix `/run/dmz/dmzd.sock` (0600) | `dmzd serve` | the local API for `dmzctl`, `dmz-mcp`, the web UI; also the emergency routes | root on the box (also inside the ssh channel of `--host`) |
| tcp **8443** (TLS, bearer tokens) | `api.listen` in dmzd.yml (R-API-14), or `dmzd serve --listen ADDR` | the network API (Prometheus, the WebUI, Terraform) | `api.listen` admits its own port on its LAN; otherwise service `api` in `lan_to_local`; never the WAN, never a wildcard |
| tcp **8443** (temporary) | `dmzctl emergency listen-on` | the emergency listener | only the `--from` network, until it expires |
| tcp **22** | sshd | administration, `dmzctl --host`, the `probe` forced command | per zone (`ssh` in `wan_to_local` / `lan_to_local`; WAN is rate-limited); `installer` is denied on ssh |
| udp **67** / **68** | Kea / the WAN client | DHCP server on the LAN zones; DHCP client on a DHCP WAN | LAN zones / WAN |
| tcp+udp **53** | dnsdist | DNS for the LAN zones and VPN tunnels | LAN zones (`dns` in `lan_to_local`), tunnels |
| tcp/udp **5301** (127.0.0.1) | knot-resolver | the resolver behind dnsdist | loopback only |
| udp **123** | chrony | NTP for the LAN zones (and the pair's follower) | LAN zones, the HA peer |
| tcp **179** | bird | BGP sessions | only the configured peers (WAN peer or tunnel peer address) |
| udp *per tunnel* (`listen_port`) | WireGuard | VPN tunnels | the WAN (`wireguard` rule) |
| ip proto **112** | keepalived | VRRP | the HA link only; never leaves on the WAN |
| udp **3780** | conntrackd | connection-state sync | the HA link only |
| tcp **7307** (`sync_port`) | the guard | HA guard sync channel | the HA link only |
| tcp **8000** | Kea | the Kea HA API | the HA link only |
| udp **7946** | the HA link-local heartbeat | peer discovery and heartbeat (link-local mode) | the HA link, fe80::/10 |
| tcp **8444** (https) | `dmzd-webbs` | the bootstrap page, one-time login code | loopback by default (ssh `-L`), or the address chosen at start |
| tcp **8445** (TLS) + udp **8445** to `ff02::1` | `dmzd-webbs` | pairing two nodes: the channel, and the link-local search | the chosen interface only |
| unix `/run/dmz/dnsnames.sock`, `/run/dmz/ha-guard.sock`, `/run/kea/kea4-ctrl-socket` | dns-names, the guard, Kea | local control and intake | root / the services |

What is open is always what the config lists: the rendered firewall (`dmzctl fw show`) is the source of truth, and `dmzctl status` and `dmzctl doctor` show what runs.
