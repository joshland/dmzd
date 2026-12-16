# A web interface for running a simple firewall at home (draft)

Owner, 2026-12-13: "we need to work on a web-interface. Webbs has a basic theme, I will try to get one from kaleb who worked on it. Let's start with the categories of configuration that the firewall permits. We expect people to use CLI and Terraform to manage the firewall, but I want to enable a web-user to operate simple firewalls at home."

Status: **draft**, categories only. Nothing here is a requirement; the open points at the end go to a decision record before any spec or code.

## What exists today

| Piece | What it does | Why it is not the home UI |
|---|---|---|
| `dmzd-webbs` ([spec](../../spec/webbs.md)) | Provisioning: the device or workstation form, the *Sense import, 16 feature boxes with four colours (R-WEB-67, R-WEB-68), structured editors, review, apply and confirm while provisioning (R-WEB-73) | First configuration only (Q-API-2); runs as its own unit during the provisioning window |
| `/ui/` on the API ([api.md](../../spec/api.md) R-API-4, R-API-7) | One page: the raw YAML document, validate, plan, apply, confirm or roll back, pair sync, alerts | Raw YAML and an API token: an operator's page, not a home user's |
| The API (`/v1/config`, `validate`, `plan`, `apply`, `confirm`, `rollback`, `status`, `alerts`, `secrets`, `dns/events`) | Everything a day-two page needs to change and apply a document safely | No read of the DHCP leases, the WAN state is only in `status` |

So the safe change path (plan, apply with a rollback window, confirm) and a feature model (the boxes) both exist. What is missing is a page for the everyday tasks of a home user, on a running box.

## The demo server (branch `ui-dev`)

`make uidemo LISTEN=<address>:8480 EXAMPLE=home` runs `cmd/dmzd-uidemo`: dmzd's real API handler on a pretend box made from one folder of `examples/` (its node file and `dmzd.yml`; `home` by default, the richest: three networks, reservations, port forwards, local names, DynDNS, WireGuard), every command answered by a fake runner and every file written to memory, so validate, plan, apply, confirm and roll back behave as on a box and leave nothing on the host. The page is read from `internal/api/ui` at each request with the box's own CSP, so an edit shows on a reload. The page logs in as on a box (R-API-25): the demo makes one web user, `demo` with the password `demo-password` (`--user`, `--password`), role `apply`. Plain HTTP, and the `/demo/` routes need no login: listen on a trusted network only. Not packaged.

The box starts as a box running the example: it is applied and confirmed once at start (`--fresh` starts empty). A run then shows only its own effects, read back under `/demo/`: `GET /demo/files` (every file on the box and its size), `GET /demo/file?path=/etc/dmz/nftables.nft` (one file), `GET /demo/commands?since=N` (the commands the box would have run, from the Nth on), `GET /demo/audit` (the API audit log: logins, failures, applies). The fake remembers what `systemctl` enabled and started; every other command succeeds, so the validators an apply calls (`nft -c`, `kea-dhcp4 -t`, ...) are not really run: the rendered files are dmzd's, the command answers are not.

## The categories

Every key of the document (the model's top level: `hostname`, `wan`, `lans`, `links`, `ha`, `bird`, `routes`, `routing`, `firewall`, `vpn`, `dns`, `ddns`, `time`, `admin`, `api`, `logging`, `lldp`, `performance`, `monitor`, `sysctl`, `doctor`, `pd`) falls into one of three tiers. The tier says what the home page offers, not what dmzd supports.

### Tier 1: everyday (the home page edits these)

| Category | Keys | What the user does |
|---|---|---|
| **Overview** | read only: `/v1/status`, `/v1/alerts` | Is the internet up, the WAN address, open alerts, a pending apply waiting for Confirm |
| **Devices and addresses** | `lan.dhcp` (`range`, `lease_time`, `reservations`) | See who is on the network; give a device a fixed address |
| **Port forwards** | `firewall.port_forwards`, `firewall.inbound` (pinholes) | Open a port to a game console or a home server, and close it again |
| **Internet access per network** | `lan.to_wan` (`default`, `rules`), `firewall.between_zones` | Block a guest or IoT network from the other networks, or from parts of the internet |
| **Local names and blocking** | `dns.overrides` (hosts), `dns.deny_names`, `dns.upstream`, `lan.dns` | `nas.home` points at the NAS; block a list of names; pick upstream resolvers |
| **Dynamic DNS** | `ddns` | Keep a name pointed at the home's changing address |

### Tier 2: set up once, changed rarely (offered, with stronger warnings)

| Category | Keys | Why it is not tier 1 |
|---|---|---|
| **Internet connection** | `wan` (`mode` DHCP or static, `address`, `gateway`, `dns`) | A wrong value takes the house offline; the rollback window covers it |
| **Networks (zones)** | `lan` list (`name`, `address`, `domain`), its NIC binding, `firewall.zones` | Renumbering a network the browser sits on loses the page (Q-WEB-3) |
| **Remote access VPN** | `vpn` (WireGuard namespaces, tunnels, peers) | The most wanted home feature ("my phone at home"); needs a key per peer, so it needs the secrets answer below |
| **IPv6** | `lan.ipv6`, `wan.ipv6` (including the HE tunnel), `pd` | Usually automatic; the tunnel needs a secret |
| **Access to the router** | `firewall.lan_to_local`, `firewall.local_ports`, `firewall.hold_ssh`, `api` | The lockout risk: the page must refuse a change that closes its own port (`allow_lockout`) |
| **Time and name** | `time`, `hostname` | Rare, harmless |
| **Backup and restore** | `dmzctl config export`, `config import`, `backup`, `restore` (R-CLI-52, R-CLI-104) | An operation, not a key; the page downloads and uploads |

### Tier 3: CLI and Terraform (the home page shows them read only, or not at all)

`ha` (every mode), `links` (bonds, bridges, VLANs), `bird`, `routes`, `routing`, IPsec, `firewall.snat` and `policy.egress_ip`, `performance`, `monitor`, `logging` (Loki), `lldp`, `sysctl`, `admin`, `doctor`, alert channels, Let's Encrypt. A box that uses any of these is still shown on the overview; its tier-3 boxes are grey with "managed from the CLI".

A box marked `managed_by: terraform` (Q-WEB-7: "terraform forever") gets the overview only: every editor is read only.

## How it maps to the webbs boxes

The 16 boxes of R-WEB-67 cover the same keys, cut by feature, not by task. The home tiers regroup them: *Zones* splits into Networks (tier 2) and Internet access per network (tier 1); *NAT* is Port forwards; *DNS* and *DHCP* become Local names and Devices; *HA*, *VIP*, *Routing*, *SNAT*, *Loki*, *Prometheus* are tier 3. The colour function (R-WEB-68) and the structured editors can be reused as they are.

## Open points (for a decision record, Q-WEB-14)

1. **Where it runs.** A: grow `/ui/` on dmzd's API listener (already has plan, apply, confirm and the rollback window on a running box), reusing webbs's boxes and editors as a library. B: let `dmzd-webbs` run past provisioning (amends Q-API-2). C: a new program. Recommended: A, one code base for the editors.
2. **Login.** Today the API takes a token pasted into the page. A home user needs a user name and password with a session cookie, which is a security decision (R-SEC-*).
3. **Secrets in the browser.** Q-WEB-4 keeps secrets out of web forms; Q-SEC-8 and R-WEB-71 let provisioning webbs store one on the device. The VPN peer keys, the DynDNS password and the HE tunnel key are tier 1 and 2 needs. Generating a WireGuard peer on the box and showing its config once (a QR code) avoids typing a secret at all.
4. **Reach.** LAN only through the `api` service (R-API-8, tcp 8443), never the WAN; the self-signed certificate until Let's Encrypt (R-ACME-5) exists.
5. **Gaps in the API.** No read of the DHCP leases (Devices needs it); the WAN state for the overview.
6. **The theme.** Kaleb's theme (webbs's design system, PR #1) for both pages.
