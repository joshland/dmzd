# Next release cycle

Written 2026-11-16, after the release candidate `v1.37.7-rc1` (commit `0f5527b`, a draft on Forgejo). Everything that was open when the candidate was cut is listed here so the next cycle starts from one place. Work is started by the owner ("once I am ready, we will begin there"); nothing below is started.
Status words: **build** (decided, to be built), **decide** (waits for the owner), **fix** (a defect, report in `bug_reports/`), **prove** (built, needs a rig run), **run** (a test not yet run), **housekeeping**.

## 0. Frozen requests (bring-up freeze, owner 2026-11-21)

**The freeze ended with M3 (owner, 2026-11-25: "M3 is done. We're moving on to next.").** These requests are now the next work; "after M3" in a row means now. Collected from 2026-11-21 under the freeze ([AUDIT-2026-11-21.md](AUDIT-2026-11-21.md)). Bug fixes are not requests: they go to `bug_reports/`.

| Date | From | Request | Note |
|---|---|---|---|
| 2026-12-21 | owner | Protocol 41 forwarding ("Add a feature request for dealing with the Protocol 41 forwarding.  We need this feature.") | Seen in a field OPNsense export: a forward of protocol `ipv6` (41) from the tunnel broker's server to an inside host that ends its own 6in4 tunnel; the migrator reports it (`protocol ipv6 is not tcp or udp`) and nothing in dmzd can carry it, so that host loses IPv6 at the cutover. `port_forwards` are TCP and UDP only (R-NAT). To settle in a decision record first: the schema (a `proto` other than tcp/udp on `port_forwards`, or its own list), the match (source host, WAN address; no ports), that a forward of 41 on the address the node's own HE tunnel (R-HE) uses is refused, conntrack and HA state sync for a portless protocol, and the migrator mapping. Generalise to GRE (47) and ESP (50) only if the record says so |
| 2026-12-21 | agent | Migrator: an interface name as a rule's source or destination (`wan`, `lan`, `opt1`: that interface's network; `wanip`, `lanip`: its address) is not read today (owner, 2026-12-21: "We don't need to worry about the loki rule for now, but we should learn from this for future users"). A field export's port forward "from WAN net" was not migrated (`the source wan is not an IPv4 address, CIDR, or a host or network alias`) | Read the *Sense interface-network names in `cidrs` (port forwards, SNAT, R-FW-59 rules) as the zone's or the WAN's network, with a test per form; pfSense writes the same names |
| 2026-12-18 | owner | The core features of OPNsense/pfSense: general filter rules, aliases, every NAT type (port forward with source and ranges and reflection, outbound, 1:1, NPTv6), static routes, schedules, URL and GeoIP tables, multi-WAN ("I need to find a way to use the same core features of -sense"; "Most of this is mission critical") | Scope all in; rules anchored to interfaces; no raw nftables; today's keys become presets. [Q-FW-21](../decision/Q-FW-21.md) decided 2026-12-19 (A, phased); multi-WAN [Q-RT-3](../decision/Q-RT-3.md) built and bed-proved; order and state in [SENSE-PARITY-PLAN](SENSE-PARITY-PLAN.md) |
| 2026-12-18 | owner | `dmzctl ifconfig` sets addresses "in systemd-network format on any interface, not just ones taken over by dmzctl"; a `dmzctl iftune` for "all of the interface features - queues, gro, tso, cksum, etc." | Today `ifconfig` only adopts NICs into roles (R-CLI-116) and `ifconfig tune` is the tuning unit's helper over a fixed `nic:` list (R-NET-16). [Q-NET-11](../decision/Q-NET-11.md); iftune closed by [Q-LINK-6](../decision/Q-LINK-6.md): `ifconfig tune` is what the owner wanted |
| 2026-11-21 | audit | webbs reduced to producing a validated `gateway.yml` that hands off to the golden path | M5 |
| 2026-11-21 | audit | Terraform and MCP integration tests (phase T on a field-like box, `dmz-mcp` validate and plan against hostc) | M5; both labelled experimental until then |
| 2026-11-21 | audit | Shared-WAN HA field pair (the lease area's planned items built or cut) | after M4 |
| 2026-11-21 | agent | `dmzctl setup` asks for or sets `firewall.hold_ssh: all` on a box managed over its WAN (the takeover now refuses such a box without it; `host adopt` already writes it) | after M3; until then the refusal message says what to add |
| 2026-11-21 | owner | Routed-networks and network-change how-tos stay as written; a `dmzctl` command that adds an interface, zone or route (today they are `gateway.yml` edits) | after M3 |
| 2026-11-21 | audit | **Built: the confirm enables it (R-CLI-72) and the doctor warns when it is off (R-CLI-107, 2.1.42).** `host confirm` enables `dmzd.service`, or `doctor` warns when it is off: without the daemon `dmzctl apply` runs in-process (no rollback timer, confirmed at once), with it the same command arms a rollback; nothing says which (the package only prints a hint) | FIELD-RUNBOOK step 6 enables it by hand meanwhile |
| 2026-11-22 | agent | A box with `dns` off and a DHCP WAN takes its resolvers from the lease: today the WAN `.network` says `UseDNS=no` and R-APPLY-40 writes only `wan.dns`, so such a box resolves through systemd-resolved's public fallback unless `wan.dns` is set (the takeover now copies the box's current servers into `wan.dns`, report-43 item 5) | after M3; a renderer and golden change, needs a decision |
| 2026-11-22 | agent | An apply through dmzd that renames NICs (the HA conversion's step 8): today `-e dmz_rename_links=true` runs in-process, with no rollback timer (report-49) | after M3 |
| 2026-11-22 | agent | The probe account's expiry timer (`dmz-probe-expire`) does not survive a reboot either; the installer's is re-armed by `provision reinsert` (report-43) | after M3 |
| 2026-11-22 | owner | Learn the routes BIRD installs and associate each with a zone automatically; keep `remote_networks` as the explicit trust bound (broad CIDRs allowed) with a way to forbid networks inside it | Shape agreed in discussion: `remote_networks: {allow: [10.0.0.0/8], deny: [...], learn: bgp}` (the list form stays and means `allow`, no learning). A prefix inside allow and not in deny (and announced, with `learn: bgp`) is routed and gets the four privileges (masquerade, legal source, resolver/time, port-forward/SNAT target); one the import filter accepts outside allow is routed with no privileges and a doctor finding; one in deny is rendered as a reject ahead of the import filter (never routed, never trusted). Deny beats allow at any prefix length. Implicit denies: the box's own networks (zones, WAN, HA link, VIPs, overlay) and every other zone's remote networks (overlap refused by validate; a learned overlap is a finding). validate and the plan print the effective trusted set per zone. Guard: a peer can only narrow inside what the owner wrote, never widen it. Optional later: `privileges:` per zone (default all four), only when a case needs it |
| 2026-11-23 | owner | Published Arch install images: base install, first-boot takeover on the target hardware, webbs and the installer login at startup, snapper whole-system snapshots booted from limine, recovery at the console; CI on Proxmox later | Plan only: [IMAGE-BUILD-PLAN.md](IMAGE-BUILD-PLAN.md). Field testing stays on the current process; after M3 |
| 2026-11-23 | owner | Wireless on dmzd devices (AP zones, later wireless or cellular uplinks) | Ideas only: [FUTURE-PLANS.md](FUTURE-PLANS.md) section 1; "that will wait" |
| 2026-11-23 | owner | IDS/IPS integration (Suricata, Snort or similar) and other security ideas | Ideas only: [SECURITY-PLANS.md](SECURITY-PLANS.md); after M3 |
| 2026-11-24 | owner | Fix the CLI and the UI flow: "too many commands, too many switches, too much complexity" | Planned in section 14, for after M3 (NEXT NEXT); the inventory is done now |
| 2026-11-24 | owner | Let's Encrypt (ACME) certificates ("add letsencrypy to next"). Nothing exists today: the API and webbs use dmzd's own self-signed certificate, pinned by its SHA-256; OPNsense's AcmeClient is a BY HAND row of `migrate check` | after M3; needs a decision record first: which names and services get a certificate (the API, webbs, a reverse proxy behind a port forward), HTTP-01 (port 80 on the WAN) or DNS-01 (which DNS provider, where its API secret lives under R-SEC-41), renewal and reload, the HA pair (one certificate on both nodes or one each) |
| 2026-11-25 | owner | AI-enable the admin as far as possible ("if we can capture this into the dmz-skill and with dmz-mcp that would be good"): read-only diagnosis tools in `dmz-mcp` (`dmz_ha_status`, `dmz_tunnel_status`, the WAN lease, recent journal lines of the dmz units, redacted like every result), and self-test checks `wan.lease` (expired or about to) and `he.update` (last update not accepted) that `dmz_test` would then report | after M3 (new tools and checks). **Done now in docs:** the skill's `references/troubleshooting.md` (upgrade, HE tunnel, WAN lease, HA pair) and its *Diagnose a running box* step, using `dmz_test`, `dmz_status`, `dmz_get_config`. **Built in 2.0.15 (R-AI-9):** metrics, rates, alerts, Prometheus and Grafana tools and the skill's metrics workflow; `dmz_ha_status`, the tunnel, the lease and the journal lines are still open |
| 2026-11-24 | owner | Dynamic DNS ("DynDNS does need to be dealt with, add that to NEXT"): OPNsense's DynDNS entries other than the HE tunnel update are BY HAND today (`section dyndnses`, plugin DynDNS); dmzd updates only the HE tunnel endpoint (R-HE-5, R-HE-6) | Decided in [Q-DNS-11](../decision/Q-DNS-11.md). Owner, 2026-11-26: "All I care about is Route53 at the moemnt, but we should look gofr more of them.  All types should be in next or next-next". NEXT: **Route53 first** (the field unit; **built in 2.0.9**, [admin/DDNS.md](../admin/DDNS.md)), Cloudflare (owner: priority 2; **built in 2.0.10**), the dyndns2 family and the custom URL; NEXT-NEXT: the rest (**built 2026-12-07, 2.1.53**: dyndns2 and custom URL, token-in-URL, provider REST APIs, RFC 2136 with TSIG, R-DNS-32 to R-DNS-36; built against documented APIs, unproven live; a few providers left BY HAND, docs/admin/DDNS.md). Every OPNsense service type is placed in [design/ddns-providers.md](design/ddns-providers.md) |
| 2026-11-25 | owner | A Layer-2 heartbeat between a shared-WAN pair's underlays on the WAN segment ("a small packet every 100ms that is intended for the peer over shared-ha wan"), possibly in Zig | after M3; decision record [Q-HA-31](../decision/Q-HA-31.md) first (it reverses R-SW-2 and R-SW-3; recommended: opt-in, Go, inside the guard) |
| 2026-11-25 | owner | `dmzctl setup` asks whether the box will be watched by Prometheus or driven through MCP, and if so steers the admin to the API ("Setup should ask if we're planning to use prometheus or mcp - and if we are, we should push users to enable the API and use the api for access"): it writes `api.listen` (R-API-14), creates the token, and prints the scrape and `dmz-mcp` settings to use | after M3; setup is in the bring-up path. Field: the unit's Prometheus found no `/etc/dmz/api.crt` because nothing had started the listener (the Q-API-3 row above) |
| 2026-11-25 | field | **Built 2026-12-06 (2.1.41, R-CLI-106).** `dmzctl dhcp reserve` (and `addr`) on a one-zone **list** `lan:` refuses with "this command works on the mapping form of `lan:` only" and no way out; the field box hit it importing its Kea reservations. Rewriting the list as a mapping by hand is equivalent (the model reads a mapping as a list of one), but is easy to get wrong: the first try dropped the zone's `link: lan0` and moved the NIC from `links:` into the zone (`apply --check` showed the .link file swap) | Accept a one-item list in `dhcp reserve` and `addr` (edit `lan[0]`); on a list of several zones, a `--zone` flag, and a refusal that names the zones and the flag. New tool `tools/kea-reservations.py` turns a Kea config's reservations into `dhcp reserve --no-apply` commands plus one apply |
| 2026-11-25 | field | A self-test check that the LAN router's IPv6 neighbour entry resolves (field: IPv6 through the LAN dead for 1–2 min after a reboot of a VM box; cause the hypervisor bridge's multicast snooping without a querier, outside dmzd) | after M3 (new check). **Done now in docs:** the skill's troubleshooting entry |
| 2026-12-14 | owner | **Built 2026-12-14 (2.1.93, R-WEB-70, R-CLI-104, R-CLI-116; bed scenario open).** webbs on the workstation: NIC placeholders by device name (`ens18`) for the WAN and every zone, resolved to MACs on the node for an automatic takeover; `dmzctl ifconfig` (list, `rename ens18 lan`) | Q-WEB-13; report-137 (`match: {name}` never matches a predictable name) |
| 2026-12-15 | owner | **Built 2026-12-15 on `ui-dev` (R-API-27; not yet merged to master).** The web page's default view shows traffic by zone, CPU, memory and storage ("We should have some kind of landing page that display's information") | [Q-WEB-15](../decision/Q-WEB-15.md): dmzd samples them itself, one hour in memory |

## 1. Where the candidate stands

Where the 1.37.7 candidate stood in November is in [COMPLETED-GOALS.md](COMPLETED-GOALS.md) (section C). Master is now 2.0.x; push budget and rig results are in the summaries ([summaries/](summaries/README.md)).

## 1a. Admin-experience track (owner, 2026-11-16)

The candidate `v1.37.7-rc1` becomes `v1.37.7` (no core change). Work outside the core goes on a separate track, so it does not sit behind the release gates above:

- **`dmzd-webbs`** ([Q-API-2](../decision/Q-API-2.md), spec [webbs.md](../spec/webbs.md)): built as a separate program and side-loaded into 1.37.7 (owner, 2026-11-16), not part of the core package. The first form in 1.37.7 is standalone only; the static-VIP and shared-WAN shapes and the spec requirements are on master after the tag, so they ship in the next release unless the owner moves the tag. Its listen address (127.0.0.1:8444) is still to be confirmed by the owner.
- **1.37.8 (the next release)**: `dmzd-webbs` gets the console listen choice (loopback by default, all interfaces or one interface address on the admin's word), NIC choices with name, MAC and link presence, and up to two extra LAN zones on their own NICs, isolated by default (R-WEB-12 to 14). Also in 1.37.8 (owner, 2026-11-16: "Yes", "VLAN setup, possibly bond setups", simplicity and redundancy at the host level): an active-backup bond of two NICs for the WAN or the LAN, VLANs on a LAN trunk, and VLAN zones (R-WEB-15). Not tested on hardware: the owner has no VLAN or bond test rig yet; the draft is checked against the core validator and the rendered files. Open: bridges are not offered, and LACP is not (it needs switch configuration).
- **Migration into `webbs`** ([Q-MIG-3](../decision/Q-MIG-3.md)): the posted OPNsense backup. pfSense is no longer in this track (see section 3, item 7).

- **Credentials stay in the browser (now: the file never leaves, R-WEB-16, WASM)** (owner, 2026-11-16, for the migration upload of [Q-MIG-3](../decision/Q-MIG-3.md)): the `webbs` page strips every credential and certificate from an OPNsense or pfSense export before anything is sent to the server. That covers the user password hashes, the CARP, sync and broker passwords, the VPN keys and pre-shared keys, the certificates and their private keys, the SNMP and API secrets, and the `*_file` references. Only the stripped document leaves the browser. The server keeps its own strip (R-MIG-2) as a second guard, so the rule holds even when the browser step is skipped. Open: the page has no script today (CSP `default-src 'none'`), so this needs a script file and a `script-src 'self'` line in the policy; the stripping and the policy change need a named test each.

The `webbs` work is admin experience: it changes no rendered output and no core behaviour, and its requirements go in `docs/spec/cli.md`. The rest of this document is the core.

## 1b. Branch feature/next-release (1.40.x), status 2026-11-16

Owner: this branch has its own 20 pushes (0 used) and gets no CI before it is merged into master; version 1.40.x. Details: [summaries/2026-11-16-1550.md](summaries/2026-11-16-1550.md).
Built and tested locally (not on a rig): report-18, report-07, features (R-AI-7), the webbs import in the browser (R-WEB-16), internal BGP (R-RTG-5 to R-RTG-7) and its OPNsense migration (R-RTG-9),
chrony on the VIP (R-TIME-16). Waiting for the rig: the BGP blocks (docs/dev/design/bird-routing.md) and R-RTG-8 (H2, the standby preference). K2 is **dropped** (Q-DHCP-4, owner 2026-11-16: relays point at each node's own address, raw sockets stay).

## 2. Decided, to build

| Item | What | Proof |
|---|---|---|
| IPsec site-to-site, route-based (Q-VPN-2, owner 2026-12-03) | strongSwan; single-node and shared-HA first, then VIP-HA active/passive with a VTI endpoint on each node; delivered on a VIP or a node address into an isolated namespace; WireGuard tunnel metrics first; one multi-rig and performance apparatus for WireGuard and IPsec (load, throughput, latency, rekey, failover gap) | **Stage 1 built 2026-12-07 (2.1.54)**: validator, swanctl.conf and XFRM interface in the namespace, nft, apply, `vpn status` over VICI, metrics, AL-VPN-1, docs/admin/IPSEC.md; the namespace bed runs dmzd's own output (tests/ipsec/bed-dmzd.sh); rig phase IP written (tests/rig/suite_ip.py), not run. Left: a rig run, stage 2 (VIP-HA) beyond render and notify, the guard's pivot driving strongswan (R-IPSEC-14), IP.REBOOT, the WireGuard half of IP.PERF, Q-VPN-4 |
| HA config sync carries everything shared and applies it on the standby by itself (Q-HA-38 B; field, owner 2026-12-11: "If we make a change, and let it sync, we need to figure out how it automatically applies to the secondary.") | Today `dmzctl ha sync push` is by hand and carries only `firewall`, `vpn`, `dns`, `monitor`, `performance` (internal/api/sync.go `SharedSections`): a `routing` edit (the field's `default_originate`) answered "nothing to push" and never reached the standby, and drift is not reported for it. Q-HA-38 B (one pair document replicated by generation, edits on the primary) is decided and its schema and replication actions are open. Build: every section that is not node-local replicates; a confirmed apply on the primary pushes it; the standby applies it under its own rollback timer; a failed push raises AL-HA-16 | a bed scenario: a `routing` edit confirmed on the primary appears and is applied on the standby with no command run there; rig I4 |

Nothing is waiting to be built from this section: every row built is in [COMPLETED-GOALS.md](COMPLETED-GOALS.md) (section B).

## 3. Waiting for the owner (decide)

1. ~~**Licence of the vendored Zig hook**~~ **Decided (Q-PKG-5, owner 2026-11-16): MIT.** The gate on the final public release is closed by that decision.
2. ~~**`ip_nonlocal_bind` default**~~ **Decided (owner, 2026-11-16): keep it** ("we will eventually use that"); the rest of this item is history. (Q-DHCP-3 option A, owner chose it for HA): K2 removes Kea as the reason; confirm it is still wanted for other services. If yes it reverses R-HA-14, R-NET-7, R-SEC-17 (no decision record existed for the `= 0` rule: it was inherited) and changes every HA golden, the sysctl docs and the rig checks `B.N1.no-nonlocal` and `V6.nonlocal`.
3. **Kea lease sanity check as a product default.** Every restart after a subnet change warns once per leftover lease (16039 suppressed journald lines after a K storm, run 426; the rig now deletes the lease file per phase). Setting Kea's `sanity-checks.lease-checks` to delete leases outside every configured subnet would stop it in production too. Not changed.
4. **Report-17 (Kea gives one address to two clients in a storm):** owner 2026-11-16: a real Kea problem, seen elsewhere, worse with relays; accepted, and an upstream report is the next step (not reproduced off the rig: see the report). Earlier text: accept it as a rare storm-only effect, try `thread-pool-size` 2, or report it upstream (Kea 3.2.1-git). Single-threaded Kea is not an option (the HA hook then loses its partner: 449 duplicates, both nodes partner-down).
5. **Other-distro packages:** put Zig into the build containers (the images then need it, docs/dev/DEPS.md) or ship the hook-less exception packages (`DMZD_NO_HOOK=1`, `rpmbuild --without hook`; doctor then raises AL-DNSN-1 on a node with lease names). The owner's earlier note: "Maybe later. Not today."
6. **Test thresholds measured near saturation:** K3 reload count (7 to 8 against 6 to 7), K2 DORA p99 (6 to 9 s against 5 s), K8 slack (20.2 to 20.5 s against 20). Tune on evidence or change the product; not changed.
7. **pfSense support (owner, 2026-11-16: "pfsense - that is part of the next development cycle which wll affect dmzd, we have a file with plans for that").** Part of the next cycle and it changes dmzd itself, not only the admin experience. The owner's plans file is not in the repository yet; its content is to be added here. Until then: the migrator refuses a `<pfsense>` root (Q-MIG-3), and the owner's "option A" wording is still to be confirmed. Owner to supply the plans file path (or paste it) and a pfSense `config.xml` with secrets removed or faked, for the fixture.

8. **report-73, the failed field `ha add` (owner, 2026-11-29).** The second box took the LAN gateway address and the WAN beside the reverted first node: a
   site outage and a provider block. Three records: Q-HA-37 (stop the second box first on a failure), Q-ALERT-4 (owner: "a significant alert if dhcp on
   wan fails when we have dhcp configured for wan", with a duplicate-address alert), Q-HA-36 (owner: `ha add` recommends the command journal, and the
   second box gets it when the first node has it). The pairing race (report-73, cause A) is a defect and needs no decision.
   **Decided and built (2026-11-29, 2.0.29):** Q-ALERT-4 B, Q-HA-36 (journal on unless `--no-journal`), Q-HA-37 C, and the pairing fix; bed V15, V16,
   V18, V19. Open: a rig run (phase Z on rig 1), and why restore, rollback and apply failed on the first node after the incident.

9. **Keeping the nodes of a pair in sync (owner, 2026-11-29, after the field `ha add`; to discuss, then a decision record).** Owner, verbatim: "We need to talk about keeping nodes in sync.  We have focussed on dns as well as dhcp but not enough on rules themselves.  We need a prooper way to propagate changes from node to node - even if this means schema changes.  We should talka bout the best approach.  dmz-mcp tokens should work across all units in a HA clustr, as should promtheus tokens."
   What exists: the peer sync (peer-sync contract, R-HA-18): the shared top-level sections `firewall`, `vpn`, `dns`, `monitor`, `performance`, pushed on request (`POST /v1/sync/push`), replacing the peer's sections whole; drift alarms AL-HA-14 and AL-HA-15. It needs `admin.peer` and the admin overlay, which `ha add` does not set up (R-OVL-5 not built), so on the field pair nothing is synced: the stale port forward on dmzd-1 went unnoticed. API tokens are per node (R-API-2, the token file holds hashes), so a dmz-mcp or Prometheus token works on one node only.

   **Decided 2026-11-29: [Q-HA-38](../decision/Q-HA-38.md) option B** (one pair document, replicated whole by generation; tokens and common secrets with it); three sub-questions open in the record.

10. **dmz-mcp answers from the designs and decisions (owner, 2026-11-29).** Owner, verbatim: "dmz-mcp should have access or supplied properties which describe designs and decisions.  It should try to make the troubleshooting as accessible as possible.  It works great, but bad answers will cripple users." Evidence from the same day: on the field pair dmz-mcp said `admin.peer` is "only for the admin tools" and "HA doesn't use it to run" (it carries config sync, key sync and alerts, R-OVL-6), took `wgha0` for the admin overlay, and proposed `admin: {peer: 10.76.2.7:8443}`, which is not the schema (a mapping; R-OVL-1). To refine, then a decision record: dmz-mcp serves the spec, contracts, alert catalogue and decided records as MCP resources (or a curated bundle shipped in the package, matched to the installed version), and a tool that answers "what does key X do / what does alert Y mean" from them; a proposed config is validated before it is shown.

11. **`ha add` for both pair shapes (owner, 2026-11-29).** Owner, verbatim: "ha add should work for vip-ha or shared-ha." Today `ha add` makes only the shared-WAN shape (R-CLI-77 scope paragraph, `internal/ctl/haadd/add.go` `Shape: "shared"`); the VIP shape and an HA VLAN stay with `ha convert`. To build: a shape choice in `ha add` (and `ha plan`), the VIP shape's WAN (static or DHCP on each node, the WAN VIP), its checks and bed scenarios. `dmzctl ha peer setup` (the admin overlay and `admin.peer` from the pairing, R-CLI-84 to R-CLI-86, built in 2.0.36) is called by `ha add` at its end; the VIP shape gets it with the shape.

## 4. Defects (fix and prove)

| Report | State | Next step |
|---|---|---|
| report-14 | **open again** (1.37.4, 1.37.5: rig-1 phase K apply after the mesh, cross-rig and failover runs fails with Kea's 60 s overlay wait, `restart kea` failed after 142 s; intermittent). Not seen on 1.37.7 runs 431 and 434, which proves nothing. | The apply failure diagnostics now print the drop-in, `wgha0`, `wg show` and the pin; the next failure shows what was in force. Likely a stale pin or a document-rendered drop-in while the overlay is not up. |
| report-17 | open (decision 3.4) | See above; a bug report with evidence exists. |
| report-18 | **fixed on feature/next-release** (test first), rig proof pending (phase P). Was:  the second apply recreates `he-wan0` on a shared-WAN node that holds the lease (`internal/apply/links.go:134`, live local = the lease, plan `any`). | Test first (a live sit link with local = the WAN lease against a plan with local `any` is not drift), then fix; prove with phase P. |
| report-07 | **fixed on feature/next-release** (R-LINK-4). | Rig phase D1. |
| report-10, 11, 12, 13, 15 | fixed, **rig proof pending** | Run the blocks that show them (report-15 is exercised by every K run: the Zig hook runs). |
| report-16 | fixed in 1.37.7; proof: K8 passes in runs 432 and 434. | None. |

**Fixed 2026-11-16 (a lab-test problem, not the fixture):** after the reboot into kernel 7.3.4 `tests/test_rig_ispfix.py::Lab::test_the_fixture_in_a_namespace_lab` failed in `make check` on a clean 970d298 too. Two causes in `tests/rig/lab_ispfix.py`: (1) a new network namespace now inherits the host's `ip_forward` (1 here) instead of starting at 0, so `ip-forward-restored` compares with the value at the start of the lab; (2) the foreign host's macvlan was made before the second `setup`, which rebuilds the lower device, and a stale macvlan carries no traffic on 7.3: it is made again after the setup. The fixture itself (`ispfix.py`) is unchanged.

Also open: **boot time before networkd** (owner, 2026-11-28: "we should consider from networkd start ,but we shuold separately track the rest of the pre-networkd sleep problems."). Phase Z now judges network-online from systemd-networkd's start (`tests/rig/sysdscan.py`) and records the time before it as `sysd.pre_networkd`, with the slowest units that finished before networkd (`tools/sysd_report.py`: the "before networkd" column). Run 967 on rig-sa: 11 to 20 s before networkd, mostly mounts (/tmp, /boot, the package cache) and "Flush Journal to Persistent Storage" finishing together at 16:13:12 on sa-b; networkd to online took under 1 s on both nodes. Next: trim the rig nodes' persistent journals, look at the Proxmox storage under the rig VMs, and see whether Q-LOG-4's journal in RAM removes the flush. Not a release gate.

Also open: the **N7 snat flake** on cli2/hostc, now [report-55](../../bug_reports/report-55.md) with the run 789 evidence; not yet reports: the **W SW1.C2** flake, and `K3.kea-log`'s "info" lines print the words ERROR and failed, so a naive grep counts them as failures (change the wording).

## 4a. Incomplete evidence

Moved to [../investigation/](../investigation/README.md) (owner, 2026-11-30): one file per symptom, sightings and the evidence wanted. INV-1 (boot wait-online, now also seen on the rig 1b nodes without dmzd), INV-2 (the update units at boot), INV-3 (the IPv6 stall after a reboot, from admin/).

## 5. Packaging and release process

- Other-distro package build and test in containers on the Forgejo docker CI host (Debian, Ubuntu, Fedora, CentOS), with the Zig decision in 3.5. The release workflow already builds them; they fail on `zig not found`.
- The release tarballs (`packaging/ci/build-binaries.sh`) lack the hook (docs/dev/DEPS.md).
- Registry fill after Publish (`publish`) has not run; read its job summary after the first publish.

- **Mandatory access control (owner, 2026-12-09).** SELinux `dmzd_t` on Fedora is in progress ([Q-FED-8](../decision/Q-FED-8.md), R-SEC-49,
  `packaging/selinux/`). AppArmor comes with apt/deb support (owner, verbatim: "We will start supportin apt/deb and we want to comply with apparmor";
  "We'll plan to enable apparmor on rig-sa, and probably rig2.  For now, we won't do anything, but plan for it."). Plan, not started: one boundary
  for both (the daemon confined; `dmzctl`, packages and the takeover in the admin's domain, R-APPLY-64), a profile for `/usr/bin/dmzd` in complain
  mode first (`apparmor="ALLOWED"` lines in the job log like the Fedora AVC lines), enforce when a series shows none; systemd hardening of
  `dmzd.service` on every family underneath. AppArmor on rig-sa, probably rig-2, enabled by the owner (`lsm=` on the kernel line). A decision
  record when the work starts. `apparmor_parser -Q` checks a profile locally.

## 6. Tests not yet run (run)

Each needs the owner's announcement first (CLAUDE.md), and the soak is last.

1. **Phase Z** (cold boots and reboots), `phases: Z; he: off` on both rigs, about 45 to 50 min each, then **stage 4** (phase E, the hostb reboot).
2. **Torture options** (phase S) and the **soak** (120 min), recorded in `docs/ci/soak/` and a summary (`tools/soak_report.py`, `tools/timing_report.py --loki`). **Gate for the final release.** The soak also records each unit's disk writes (cgroup `io.stat` write bytes, plus the journal, the Kea lease file and the Knot Resolver cache) to set the Q-LOG-4 defaults.
3. **Perf P/Q** once report-18 is fixed (`P.M.C2` fails today; `M.sa.lease` was a harness race, fixed).
4. N13 (the Kea gate R-HA-33, opt-in) is still unproven; the doctor MTU rig block (R-DOC-6) and the shaping rig blocks (F-1) were never written.
5. A full green pass on one build across vip-ha, shared-ha and single (the last four stages above ran on 1.37.6).
6. **`dmzd-webbs` form, IPv6 and pair mode** (R-WEB-17 to R-WEB-24, [webbs-form.md](design/webbs-form.md), [webbs-pairing](../contracts/webbs-pairing.md)): built and tested on one host only. Still to run or write:
   - **Two machines.** Pair two real boxes over IPv6 link-local (search, code, paired form, save both, each console's install), on the interface chosen at the menu. A rig block for it; today only a loopback test and one test on a real interface of the test host (`TestDiscover_RWEB19_FindsAPeerOnTheLink`, skips without a link-local interface) exist.
   - **Wrong codes on a real link:** three wrong codes lock, a right code is then refused, twelve switch pairing off, and the program keeps running (R-WEB-20).
   - **The console glue** in `cmd/dmzd-webbs` (the stdin reader shared by the pairing dialog and the install question, the `pair` command, the pairing lines printed at start) has no test; only `ConsolePair` is driven.
   - CI: the job `webbs` of ci.yml runs the headless-browser tests (import, form script, paired page) with Chromium installed in the container; it is allowed to fail until it has run green on the runner (1.40.22).
   - ~~**A browser test of the page script**~~ **done 2026-11-17** (`TestForm_RWEB17_BrowserScript`, `TestForm_RWEB24_BrowserScriptPaired`, headless Chromium over the DevTools protocol, `internal/webbs/e2e/form.mjs`): the fixed text follows the network field, the draft is refreshed by a post to /draft only, zones are added and removed, on the plain and on the paired page. Still not browser-tested: the Save both button and the console dialog.
   - **IPv6 pairs:** a pair with LAN IPv6 and an IPv6 zone (`ha.vip.lan6` is the first LAN's) against a rig; the validator accepts the drafts, nothing ran.
   - **Static WAN IPv6** (`wan.ipv6` static) has no test of its own; bonds and VLANs in the paired view were not exercised (R-WEB-15 is also without hardware).
   - **Install on the second node** from its own console after a paired save, with sudo.
   - **Not built:** the VRRP secret and sync key over the pairing channel (Q-WEB-1 item 7), the 6in4 tunnel on a pair's WAN, `lan.ipv6.ra` and `dns`.

## 7. Remaining remediation (unchanged, docs/dev/REMEDIATION_PLAN.md)

F-2, A-5 (v1 to v2 pre-pass), the guard socket API, F-4, F-6 to F-13, shaping rig blocks, doctor MTU rig block R-DOC-6.

## 8. Housekeeping

- ~~The rig experiments `k.vipexp` and `k.st`~~ removed from `tests/rig/suite_k.py` (2026-11-16: K2 dropped by Q-DHCP-4; the single-thread experiment's result is in report-17).
- The rig run scripts (`rigrun.sh`, the chain scripts) live in a session scratchpad; the useful one (a `rigrun.sh` whose wait loop survives Forgejo API timeouts and a counter that does not match `ERROR` inside passing lines) belongs in `tools/`.
- CI `netns` job: red, allowed to fail (the runner refuses `unshare -Urnm`).
- Dev summary due about every 4 h of active work (last: `docs/dev/summaries/2026-11-15-0645.md`).

## 9. Suggested order

1. Owner answers: hook licence (3.1), then 3.2 to 3.6. Nothing else blocks on the rest.
2. Build K2 with its tests and goldens; fix report-18; diagnose report-14 on the next failure.
3. One full pass on the new build (R, B C D V, W L, N, M, X, F/G, single lane, K, P/Q): batch pushes.
4. Announce and run Z, stage 4, the torture options, then the soak.
5. This branch is **1.40.x** (owner, 2026-11-16: 1.40, dot releases as needed): tag `v1.40.0-rc1` when the branch is merged and proved, then the final tag.

## 10. Routing and WireGuard protocols mode (owner, 2026-11-19; Q-VPN-1, Q-V6-4, Q-V6-5)

Held for after the field units are out; it needs a full test cycle (rig phases M, X, O, H and new IPv6 blocks), and the WireGuard changes were called feature creep for the current release.

1. IPv6 and dual-stack BGP over the existing numbered scheme (R-BGP-10). (Static IPv6 `remote_prefixes`, AllowedIPs, the `ipv6_addr` set and IPv6 forward rules per tunnel moved INTO the current release by Q-V6-5, owner 2026-11-19.)
2. `mode: protocols` per endpoint: one WireGuard interface per endpoint with 0/0, fixed link-local addresses, unnumbered BGP (extended next hop, RFC 8950), firewall policy per interface (`iifname`). The numbered `routing: bird` stays for hand-configured peers. A rig spike first: bird over fixed link-local on a wg interface, `external` peers, from BIRD as packaged on Arch.
3. The per-site ASN plan: private 32-bit ASNs, one per site, the HA pair shares one, distinct ASNs validated within a config.
4. **Loop protection (owner requirement; built 2026-12-07, 2.1.50, R-BGP-11 to 14, R-RTG-12 to 14, the filter scheme is Q-RTG-7):** import only prefixes inside the allowed set, no re-export from one endpoint to another unless declared, max-prefix limits, no 0/0 from a peer unless declared; tests that a two-site and a three-site mesh does not loop.
5. The IPv6 carving of `routed:` / `prefix: auto` / `assign` is Q-V6-4 (option C, decided) and Q-V6-5 (the carving rule, open). Part of it may land in the current release: see Q-V6-5.

## 12. webbs: one predictable migration flow (owner, 2026-11-20; Q-WEB-6)

Owner, after field use: the flow is still awkward; "we must focus on device configuration. The flow must be predictable". The order he wants: accept the device style and configure the basic LAN/WAN/HA settings first (addresses, hostnames), then treat the *Sense export as a config migrator, walk through the import settings, and return to a final state with the overall view; enforce this for the client too and give the admin good expectations. Proposal and options: [Q-WEB-6](../decision/Q-WEB-6.md) (four enforced steps, Device, Import, Walk the import, Overall review; a step indicator and a *what happens next* text on every page and in the console client; the state file resumes at the right step). **Decided 2026-11-20: option B** (the expert path is not built unless asked); next is the spec (R-WEB-46 onward), named tests, build; related: Q-WEB-5 (HA link on a two-NIC pair, belongs to step 1), section 11 (the Terraform ending is a branch of step 4).

## 13. webbs console client: a visible prompt, a `status` command, visible state changes (owner, 2026-11-20)

Owner: the terminal dialog of `dmzd-webbs` (R-WEB-21 to 23, 33, 40) is good because it works on virtual consoles and ssh terminals, but its output is poor: "There is no visible prompt for entering 'pair', we should add a 'status' command to give the admin a clear indication of the operations. We should also give a visible prompt indicating that pairing has succeeded and one side is no longer accepting cli input until the config is executed. We can also print some messages indicating that the web interface has done _something_." Status **build** (an owner request, no open question; the requirement ids are allocated in `docs/spec/webbs.md` from R-WEB-46 on, with the step names of Q-WEB-6 if that is confirmed):

1. **A visible prompt, always.** Every wait for input prints a prompt line that names what can be typed (`webbs> (pair, status, help, quit)`), not a bare cursor; the pairing question, the code question, the install and takeover questions (R-WEB-33) each print their own prompt with the accepted answers. Plain text only: no cursor addressing, no colour needed, 80 columns, so a virtual console and a dumb ssh terminal both work (colour or bold only when stdout is a terminal that says so, off with `NO_COLOR`).
2. **A `status` command** at every prompt: one block of lines that says where the session is (the step: Device, Import, Walk, Review once Q-WEB-6 is decided; today the last step of the state file, R-WEB-42), this node and its role, the peer and whether it is paired (name, fingerprint cut to 12 digits, since when), whether a draft exists and where it is saved, whether the peer's draft was sent or received, what webbs waits for next and who has to do it (this console, the web page, the peer), and the last few activity lines (R-WEB-41). It changes nothing and is also available as `dmzd-webbs status` from another terminal (reads the state file and log of the operating user, no root, as `log`, R-WEB-43).
3. **Pairing success is announced and the hand-over is shown.** When pairing succeeds, a framed block prints: `PAIRED with <peer>.`, which node now drives, and on the node that does not: `This console no longer accepts input until the configuration is executed on <peer>. Nothing to type here; run 'dmzd-webbs status' from another terminal to watch.` The console then shows a live status line that changes only when the state changes (no scrolling spinner); `Ctrl-C` is still offered and says what it leaves behind.
4. **The web interface reports into the console.** Each thing the web page does prints one line on the console as it happens (page opened and by whom, login accepted, import loaded, conversion done with counts, draft saved, peer draft sent or received, install asked, takeover run), with the time; the same events as the activity log (R-WEB-41), never a secret, code or file content.

**Proof.** Unit tests on the console writer with a scripted terminal (the prompt text at each wait, `status` output for each state of a session: before pairing, paired and driving, paired and handed over, draft saved, takeover run), a test that nothing but plain ASCII is printed without a terminal, and a test that `status` changes nothing. The terminal-level proof in the field (R-WEB-40's open point) is done by the owner on the two nodes.

## 11. webbs Terraform mode: from a *Sense export to Terraform plus field nodes (owner, 2026-11-20)

Owner: "webbs should have a terraform mode too: 1. create a basic config on the dmzd node(s), then write out a terraform demo plan for deploying the migrated configuration from *Sense to tf + field nodes." Nothing here is started; the spec requirement ids are to be allocated in `docs/spec/webbs.md` (R-WEB-46 onward) before any code, and the behaviour questions below need a decision record (Q-WEB-7) before the build.

**What it is.** After the import and edit (R-WEB-32) or the plain network-plan form, webbs offers a second ending beside *Save and install*: **Terraform mode**. Two steps, in this order:

1. **Basic config on the node(s).** webbs installs a minimal bootstrap document on each node (the one it runs on, and the peer when paired, R-WEB-23): the interfaces and addresses, the management listener (`dmzd serve --listen`, or the unix socket for a local Terraform), an API token for Terraform (`dmzd token create terraform`), and the existing takeover with its confirm-or-roll-back window (R-WEB-33). Nothing else is applied by hand: the migrated policy is carried by Terraform in step 2. Secrets are not part of the bootstrap or of the written plan (Q-SEC-4: they are set through the write-only secrets API, `dmz_secret`).
2. **A Terraform demo plan.** webbs writes a directory (default `~/.dmzd/terraform-demo/`, mode 0700, never under `/root` for sudo, as R-WEB-41) that deploys the migrated configuration to the node(s) with the provider in `terraform/` (`dmz_config`, `dmz_secret`, `dmz_status`):
   - `versions.tf`, `providers.tf`: one `provider "dmz"` alias per node (endpoint, `cert_sha256` of that node's API certificate, token from a variable), so a pair is two aliases and a field fleet is a `for_each` over a map of nodes.
   - `main.tf`: one `dmz_config` per node with `document = file("nodes/<name>.yml")` and `window_minutes`; a `dmz_status` data source per node and an output that shows the version and HA role after the apply.
   - `nodes/<name>.yml`: the converted, edited `gateway.yml` of each node (the reviewed text from the editor, not the raw conversion), one per node.
   - `secrets.tf`: one `dmz_secret` per secret the migration listed as *Review* or *not migrated* (VPN keys, broker passwords, ...) with `value = var.<name>` (sensitive, no default); the values never pass through webbs (R-WEB-16: credentials stay out).
   - `variables.tf`, `terraform.tfvars.example`: tokens, certificate fingerprints, secret values; `README.md`: the order (bootstrap, `terraform init`, `plan`, `apply`), what the confirm window does, how to roll back, and that a document edited on a box shows up as a change in the next plan.
   - "Field nodes" means more than the pair that was migrated: the plan is written so a site list (`nodes = { site-a = {...}, site-b = {...} }`) adds a node by adding a map entry and a `nodes/<name>.yml`; the first version writes the migrated pair plus one commented-out example field node.

**Where it sits.** A new button on the review-and-edit page (*Write a Terraform plan*) and a `dmzd-webbs terraform` subcommand for the console flow; both run on the server from the saved draft text, no script (R-WEB-16 unchanged), and log events `terraform-plan-written` (path, number of nodes, number of secrets; never contents) to the activity log (R-WEB-41) and a step `terraform-written` to the state file (R-WEB-42).

**Open (decide, Q-WEB-7; recommendations in brackets):**
- Whether the bootstrap is the existing network-plan draft reduced to the access path [yes: reuse the validated form output, add the management listener and token].
- Whether the plan embeds the whole converted document per node or splits it into per-section files [whole document first: the provider has one `dmz_config` per box; per-object resources wait for the schema v2 restructure, see terraform/README.md].
- Reaching the box from another machine: the rendered firewall has no rule that admits the API listener (Q-API-1, still open); until decided the demo plan runs Terraform **on the node** over the unix socket, and the README says so.
- Whether `terraform`/`tofu` is run by webbs itself (no: webbs only writes files).

**Proof.** Unit tests for the file writer (golden text of a pair plan and of a one-node plan, secrets never present in any file, mode 0700/0600, no write under `/root`); a test that every `nodes/<name>.yml` passes the CLI validator; the single-node rig lane (phase A `tf-*` blocks) extended to run a generated plan end to end with OpenTofu against a bootstrapped node (plan, apply, confirm, drift shows in the next plan, `dmz_secret` presence check). The Q-SEC-4 provider path is also still **unproven against a real terraform or tofu**: this item closes that gap.

## 14. The CLI and the UI flow for ordinary admins (owner, 2026-11-24; after M3)

Owner, 2026-11-24: "Our command line is still far too complex for ordinary mortals. I will have to address that soon as well. TOo many commands,
too many switches, too much complexity. I will need a plan, it can be in NEXT or NEXT NEXT, but we have to actually fix the cli and the UI flow."

**Where it stands (inventory, 1.40.87).** `dmzctl` has 43 top-level commands and 188 flag definitions (119 distinct long flags); there are
10 binaries. Bringing up one box touches nine entry points that overlap: `host` (check, adopt, takeover, status, confirm, rollback, probe),
`takeover`, `bootstrap` (preflight, rollback), `provision` (start, off, reinsert, status, terraform), `installer` (enable, disable, status,
shell, dialog), `probe` (enable, disable, status), `setup` (and the `dmz-setup` binary), `webbs` (on, off, status) and the `dmzd-webbs` binary.
Three of them have their own `rollback` or `confirm`. A migration adds `migrate` and, with Q-MIG-5, `migrate check` and `migrate cutover`.

**The plan.** Not built before M3 (the freeze); the shape below becomes a decision record (Q-CLI-19) with options when M3 is done, then spec,
then build.

1. **Task-shaped top level, about eight verbs**, each named for what the admin wants, not for the mechanism: bring up a box, see its state,
   change it (plan, apply, confirm in one), undo (rollback and restore points), migrate (convert, check, cutover), HA, doctor, help. Every
   other command moves under one `advanced` group: kept, hidden from the main help.
2. **At most three flags per task command in the main help.** Everything else comes from gateway.yml, is detected (NICs, role, the peer) or is
   asked in the dialog. A flag that only a test or the rig uses is not in the help.
3. **One guided flow, two faces.** The console dialog and webbs walk the same steps (device, import, walk, final interfaces, review) on the same
   state file (R-WEB-55); the console is not a second, different path. One `confirm` and one `rollback` for every kind of change.
4. **Fewer binaries for the admin:** `dmz-setup` folds into the bring-up verb; `dmzd-webbs` is started only by `dmzctl` (it already is by
   `webbs on`).
5. **Measured, not argued.** A list of ten field tasks (bring up a single box, pair it, migrate from *Sense beside the old box, cut over, add a
   port forward, add a zone, recover from a bad apply, rotate a secret, read why the box is unhealthy, hand it to Terraform) with the commands and
   flags each takes today and with the new shape; the owner runs the list on the local KVM bed (tests/vm) before and after.
6. **Compatibility.** The old commands stay as hidden aliases for one minor line; each prints the new form it maps to.

**Field baseline (owner, 2026-11-25).** The commands the owner typed to bring up, migrate, change, debug and fix the first field unit
(a single box, 1.40.9x to 1.40.103; Prometheus and Grafana set up beside it, Alertmanager not yet). This is the "today" column of item 5:

| Task | Commands used |
|---|---|
| Bring up | `setup`, `bootstrap`, `host check`, `host takeover` (`--rename-links`, `--help`) |
| Migrate | `migrate opnsense -in FILE -out DIR` (and `--help`) |
| Change | `validate`, `apply --check`, `apply` (and `--help`), `confirm` |
| See and debug | `status`, `routing status` (output saved to a file for a report), `journal`, `journal on`, `ipv6 tunnel status`, `ipv6 tunnel update` |
| Find a command | bare `dmzctl`, `dmzctl --help`, `dmzctl \| less`, `dmzctl routing` |

What it shows:
- **14 of 43 top-level commands** were used; 6 flags (`--check`, `--rename-links`, `-in`, `-out`, `--help`, `on`). Not used while
  troubleshooting: `doctor`, `test`, `diag`, `plan`, `rollback`, `restore`, `backup`, `host confirm` (the takeover confirms by itself).
  At the shell the admin went to `status`, `routing status` and `journal`; the rest of the diagnosis ran through `dmz-mcp` and the dmzd skill,
  which were set up on the unit and used for troubleshooting during the deployment (owner).
- **Three bring-up entry points in one session** (`setup`, `bootstrap`, `host takeover`): the overlap the inventory above names.
- **`--help` was needed** on `apply`, `migrate opnsense` and `host takeover`, and the top-level help (55 lines) was piped through `less`.
- **Typos** (`confimr`, `migrae`) print a usage line and the 45 command names, with no suggestion of the near match.
- **`sudo` both ways:** `status`, `validate`, `journal`, `setup` were run with and without it; without root they print a partial view
  (`status`: cannot read gateway.yml), so the admin has to know which commands need root.

Step 1 (typos, root rule, short help; R-CLI-88 to 90) and the first slices of `change`, `undo`, `--stage` are built: see [COMPLETED-GOALS.md](COMPLETED-GOALS.md) (section D).
- Next: the verb map (`change`, `undo`, the `status`/`doctor` merges, `setup`), hiding the timer- and daemon-only commands, aliases.

## 15. webbs feature boxes and `dmzctl config` (owner, 2026-12-04; Q-WEB-12, decided)

The spec work and the build are listed in the Actions of [Q-WEB-12](../decision/Q-WEB-12.md): a status box per feature (Zones, Routing, DNS, DHCP, Time, Management, VIP, NAT, SNAT, HA with its mode, Loki, Prometheus; IPv6 tunnels, DynDNS; Let's Encrypt when implemented) in grey, green, yellow or red, as the navigation, with the final review as the one gated exit; secrets taken and applied on the device, a hidden ssh-script page on the workstation, an env file for Terraform; and `dmzctl config backup|restore|import|export|migrate` with one unified export document, a zone-to-interface prompt on import and an error from apply for every empty referenced secret.

## NEXT-NEXT (after 2.0)

Items the owner placed after NEXT; each is discussed and refined here before it gets a decision record.

| Date | From | Item | Note |
|---|---|---|---|
| 2026-12-21 | owner | Localization ("I think we need to add localization to NEXT or NEXT-NEXT.  I need my migration to work.") | Placed here, after the migration work, which comes first. To refine before a decision record: which surfaces (the web UI first, then `dmzctl` messages, the migration report, the docs), which languages, and how messages are kept (Go message catalogues for the CLI and the daemon's API errors, the page's own string table); rendered configuration and the goldens stay English |
| 2026-11-30 | owner | dmz-mcp: limited, targeted packet capture ("We should add a new dmz-mcp capability - limited range targetted packet capture.  Add it to next-next. MCP should hint towards things like missing NAT as we recently saw.") | Built in 2.0.47 and 2.0.48 (see COMPLETED-GOALS.md). **Built 2026-12-07 (2.1.51, Q-AI-3 provisional):** the conntrack lookup, the dhcp-to-vip, inbound-not-forwarded, conntrack-no-nat and conntrack-unreplied findings. **Left:** a rig block and run, a field run. |
| 2026-11-30 | owner | Flow charts of the admin workflows ("We need to workout flow-chart workflows.  Standalone Setup, HA Conversion, Standalone TF setup, Wireguard Roadwarrior Setup, Wireguard S2S setup") | One chart per workflow, from the commands as they are today (docs/admin/FIELD-OPERATIONS.md, docs/install/), each step with its command, its check and the way back; the Q-CLI-19 verb map (docs/dev/CLI-REVIEW.md) shows where the CLI simplification will shorten each. Format and home to settle (Mermaid in docs/install and docs/admin renders on Forgejo; dmzd-webbs could show the same). |
| 2026-11-26 | owner | Dynamic DNS, the remaining provider families: token-in-URL providers (DuckDNS, FreeDNS, Namecheap, ...), provider REST APIs (DigitalOcean, Gandi, Hetzner, Porkbun, GoDaddy, IONOS, netcup, Azure DNS, ...), RFC 2136 with TSIG | **Built 2026-12-07 (2.1.53).** Q-DNS-11's entry form; the list and the schedule in [design/ddns-providers.md](design/ddns-providers.md); NEXT builds Route53, Cloudflare, dyndns2 and the custom URL |
| 2026-11-26 | owner | LLDP support ("for next-next let's add lldp support"; prompted by the field unit's WAN drops, which were the upstream switch's STP BPDUs) | Built in 2.0.47 to 2.0.49 (see COMPLETED-GOALS.md). **Built 2026-12-07 (2.1.51, Q-LINK-3 provisional):** link and member files, `dmz_lldp_neighbor`, AL-LINK-2/3, the pair cabling comparison in the doctor (R-LINK-16), the status warning. The proof example is `reference/examples/gateway-lldp.yml` (2026-12-07). **Left:** a rig block and run. |
| 2026-12-03 | owner | Active/active IPsec for VIP-HA ("put Active/Active ipsec in Next-Next. That will require routing protocols, and we might need to work out various testing endpoints") | Both nodes hold a tunnel and routing (BIRD) picks the path; needs a peer that accepts two and test endpoints for it. After IPsec in NEXT (Q-VPN-2 option 4). |
| 2026-12-16 | owner | Site-to-site VPN from the page ("for the UI, VPN covers road warrior, which is great.  I also need to setup Site to Site VPN setup for Wireguard and IPsec.") | Decided in [Q-WEB-17](../decision/Q-WEB-17.md); built on `ui-dev` (R-API-32, R-API-33); not yet brought up against a real remote peer |
| 2026-12-13 | owner | A web interface for home users to operate a simple firewall ("We expect people to use CLI and Terraform to manage the firewall, but I want to enable a web-user to operate simple firewalls at home"); theme from webbs (Kaleb) | Categories drafted: [web-home.md](design/web-home.md); decision record Q-WEB-14 next |
| 2026-12-17 | owner | Page transitions in the UI: a fast whirl and dissolve of the old tab that fans out into the new one ("Save the whirl-and-fan plans, and when the new theme arrives from Kaleb, we'll give it a whirl.") | Parked until Kaleb's theme; plan in [ui-transitions.md](design/ui-transitions.md) |
| 2026-11-25 | owner | DNS-01 for Let's Encrypt, Route53 first, then other providers on request | Decided in [Q-SEC-5](../decision/Q-SEC-5.md) and [Q-SEC-7](../decision/Q-SEC-7.md): NEXT builds HTTP-01, NEXT-NEXT adds DNS-01, sharing the Q-DNS-11 provider clients. **State:** the RFC 8555 client, HTTP-01 responder, store and renewal timing are built (`internal/acme`, R-ACME-1 to 4, 6, 7; not wired into the daemon); planned: the port 80 opening, the pair order and the pinning clients' public-chain mode (R-ACME-5, 8 to 10), then DNS-01. |
| 2026-11-25 | owner | dmzd asks for the extra packages a feature needs when the feature is turned on ("we could make dmzd request additional packages if the features are enabled.  For instance, loki and grafana-alloy.  Add it to next-next We can discuss and refine the idea there") | To discuss. What exists: the apply already installs the packages a configuration needs (the plan's package step, e.g. Kea when `lan.dhcp` is set; packaging/deps.tsv tiers), `dmzctl features` lists what is on and what it needs (R-AI-7), and `dmzd-features` / `dmzd-prometheus` pull dependencies in as packages. Open points: which features get a package set (log shipping: alloy to a Loki; metrics: `dmzd-prometheus`; others), whether dmzd installs them during the apply or only asks (plan shows them, `apply` installs on confirmation), where the endpoints and credentials live (gateway.yml plus R-SEC-41 secrets), whether a Loki or Grafana server ever runs on the firewall itself (likely not: the box ships to them), and the Debian/RPM names |

## Future development (notes)

- **The standby could not reach remote networks that arrive by BGP over WireGuard (owner, 2026-12-04; closed as a bug in the WireGuard node's own bird config, not in dmzd).** From dmzd-1 (standby) a ping to 10.77.5.77 reached the WireGuard node (colo-wg, 10.76.2.9, on the same LAN) and was answered, but the reply never came back. colo-wg's bird had installed `10.76.2.0/24 via 10.76.2.5 proto bird metric 32` (learned from dmzd's BGP, next hop the VIP), and it beat its connected route `10.76.2.0/24 dev ens18 metric 100`, so the reply to 10.76.2.7 went to the VIP (dmzd-0), not to dmzd-1. From the active node it worked because the VIP is its own address. Owner's reading: bird must not override a subnet the box is connected to; the fix is on colo-wg (an import filter that rejects a directly connected prefix, or a connected-route metric below 32). Nothing in dmzd changes: R-BGP-3 still exports the LAN to its neighbours. Worth a line in the BGP admin guide for a peer on the same segment ("reject your own connected prefixes on import"). Open only if dmzd-1 still cannot reach 10.77.x.x after the colo-wg fix: then the unconfirmed point is whether dmzd-0 forwards a hairpinned reply.
- **Revisit NAT reflection (Q-FW-14, owner 2026-11-17).** No hairpin rule is rendered today; internal clients use split DNS. When the NAT policy per zone pair (Q-FW-13) is built, reconsider reflection as one policy line ("zone Z reaches the forward's WAN address", option C) and test a LAN client that has the WAN address hard-coded.
