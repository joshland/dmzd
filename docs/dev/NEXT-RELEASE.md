# Next release cycle

Written 2026-11-16, after the release candidate `v1.37.7-rc1` (commit `0f5527b`, a draft on Forgejo). Everything that was open when the candidate was cut is listed here so the next cycle starts from one place. Work is started by the owner ("once I am ready, we will begin there"); nothing below is started.
Status words: **build** (decided, to be built), **decide** (waits for the owner), **fix** (a defect, report in `bug_reports/`), **prove** (built, needs a rig run), **run** (a test not yet run), **housekeeping**.

## 0. Frozen requests (bring-up freeze, owner 2026-11-21)

**The freeze ended with M3 (owner, 2026-11-25: "M3 is done. We're moving on to next.").** These requests are now the next work; "after M3" in a row means now. Collected from 2026-11-21 under the freeze ([AUDIT-2026-11-21.md](AUDIT-2026-11-21.md)). Bug fixes are not requests: they go to `bug_reports/`.

| Date | From | Request | Note |
|---|---|---|---|
| 2026-11-21 | owner | An operations journal switched on by a flag (Q-LOG-3) | **Exception: built now**, for field debugging (R-LOG-12) |
| 2026-11-21 | audit | webbs reduced to producing a validated `gateway.yml` that hands off to the golden path | M5 |
| 2026-11-21 | audit | Terraform and MCP integration tests (phase T on a field-like box, `dmz-mcp` validate and plan against hostc) | M5; both labelled experimental until then |
| 2026-11-21 | audit | Shared-WAN HA field pair (the lease area's planned items built or cut) | after M4 |
| 2026-11-21 | owner | Open other ports on the firewall's own LAN interface (a web page, SNMP, an exporter) and limit a service to some source networks | Q-FW-16 (open, not built): `firewall.local_ports`. Needs the ports and sources from the owner; after M3 |
| 2026-11-21 | agent | `dmzctl setup` asks for or sets `firewall.hold_ssh: all` on a box managed over its WAN (the takeover now refuses such a box without it; `host adopt` already writes it) | after M3; until then the refusal message says what to add |
| 2026-11-21 | owner | Routed-networks and network-change how-tos stay as written; a `dmzctl` command that adds an interface, zone or route (today they are `gateway.yml` edits) | after M3 |
| 2026-11-21 | audit | `host confirm` enables `dmzd.service`, or `doctor` warns when it is off: without the daemon `dmzctl apply` runs in-process (no rollback timer, confirmed at once), with it the same command arms a rollback; nothing says which (the package only prints a hint) | FIELD-RUNBOOK step 6 enables it by hand meanwhile |
| 2026-11-22 | agent | A box with `dns` off and a DHCP WAN takes its resolvers from the lease: today the WAN `.network` says `UseDNS=no` and R-APPLY-40 writes only `wan.dns`, so such a box resolves through systemd-resolved's public fallback unless `wan.dns` is set (the takeover now copies the box's current servers into `wan.dns`, report-43 item 5) | after M3; a renderer and golden change, needs a decision |
| 2026-11-22 | agent | An apply through dmzd that renames NICs (the HA conversion's step 8): today `-e dmz_rename_links=true` runs in-process, with no rollback timer (report-49) | after M3 |
| 2026-11-22 | agent | The probe account's expiry timer (`dmz-probe-expire`) does not survive a reboot either; the installer's is re-armed by `provision reinsert` (report-43) | after M3 |
| 2026-11-22 | owner | Learn the routes BIRD installs and associate each with a zone automatically; keep `remote_networks` as the explicit trust bound (broad CIDRs allowed) with a way to forbid networks inside it | Shape agreed in discussion: `remote_networks: {allow: [10.0.0.0/8], deny: [...], learn: bgp}` (the list form stays and means `allow`, no learning). A prefix inside allow and not in deny (and announced, with `learn: bgp`) is routed and gets the four privileges (masquerade, legal source, resolver/time, port-forward/SNAT target); one the import filter accepts outside allow is routed with no privileges and a doctor finding; one in deny is rendered as a reject ahead of the import filter (never routed, never trusted). Deny beats allow at any prefix length. Implicit denies: the box's own networks (zones, WAN, HA link, VIPs, overlay) and every other zone's remote networks (overlap refused by validate; a learned overlap is a finding). validate and the plan print the effective trusted set per zone. Guard: a peer can only narrow inside what the owner wrote, never widen it. Optional later: `privileges:` per zone (default all four), only when a case needs it |
| 2026-11-23 | owner | Published Arch install images: base install, first-boot takeover on the target hardware, webbs and the installer login at startup, snapper whole-system snapshots booted from limine, recovery at the console; CI on Proxmox later | Plan only: [IMAGE-BUILD-PLAN.md](IMAGE-BUILD-PLAN.md). Field testing stays on the current process; after M3 |
| 2026-11-23 | owner | Wireless on dmzd devices (AP zones, later wireless or cellular uplinks) | Ideas only: [FUTURE-PLANS.md](FUTURE-PLANS.md) section 1; "that will wait" |
| 2026-11-23 | owner | IDS/IPS integration (Suricata, Snort or similar) and other security ideas | Ideas only: [SECURITY-PLANS.md](SECURITY-PLANS.md); after M3 |
| 2026-11-24 | agent | `sense-diff` (the cutover difference report, [admin/MIGRATE-CHECK.md](../admin/MIGRATE-CHECK.md)) shipped in the package | **Exception: built** as `dmzctl migrate check` (R-MIG-17) ([Q-MIG-5](../decision/Q-MIG-5.md), owner: "this is a requirement for the field test bootstrap") |
| 2026-11-24 | owner | A migrated node beside the *Sense box with its own addresses: proposed addresses, a final interface configuration screen, parallel defaults (DHCP off, no VIPs, BGP flagged, forwards on its own WAN, HE tunnel off), `dmzctl migrate cutover` | **Exception: built now** ([Q-MIG-5](../decision/Q-MIG-5.md)); R-MIG-15 to 19, R-WEB-66, R-HE-7 |
| 2026-11-24 | owner | Fix the CLI and the UI flow: "too many commands, too many switches, too much complexity" | Planned in section 14, for after M3 (NEXT NEXT); the inventory is done now |
| 2026-11-24 | owner | Let's Encrypt (ACME) certificates ("add letsencrypy to next"). Nothing exists today: the API and webbs use dmzd's own self-signed certificate, pinned by its SHA-256; OPNsense's AcmeClient is a BY HAND row of `migrate check` | after M3; needs a decision record first: which names and services get a certificate (the API, webbs, a reverse proxy behind a port forward), HTTP-01 (port 80 on the WAN) or DNS-01 (which DNS provider, where its API secret lives under R-SEC-41), renewal and reload, the HA pair (one certificate on both nodes or one each) |
| 2026-11-25 | owner | AI-enable the admin as far as possible ("if we can capture this into the dmz-skill and with dmz-mcp that would be good"): read-only diagnosis tools in `dmz-mcp` (`dmz_ha_status`, `dmz_tunnel_status`, the WAN lease, recent journal lines of the dmz units, redacted like every result), and self-test checks `wan.lease` (expired or about to) and `he.update` (last update not accepted) that `dmz_test` would then report | after M3 (new tools and checks). **Done now in docs:** the skill's `references/troubleshooting.md` (upgrade, HE tunnel, WAN lease, HA pair) and its *Diagnose a running box* step, using `dmz_test`, `dmz_status`, `dmz_get_config`. **Built in 2.0.15 (R-AI-9):** metrics, rates, alerts, Prometheus and Grafana tools and the skill's metrics workflow; `dmz_ha_status`, the tunnel, the lease and the journal lines are still open |
| 2026-11-24 | owner | Dynamic DNS ("DynDNS does need to be dealt with, add that to NEXT"): OPNsense's DynDNS entries other than the HE tunnel update are BY HAND today (`section dyndnses`, plugin DynDNS); dmzd updates only the HE tunnel endpoint (R-HE-5, R-HE-6) | Decided in [Q-DNS-11](../decision/Q-DNS-11.md). Owner, 2026-11-26: "All I care about is Route53 at the moemnt, but we should look gofr more of them.  All types should be in next or next-next". NEXT: **Route53 first** (the field unit; **built in 2.0.9**, [admin/DDNS.md](../admin/DDNS.md)), Cloudflare (owner: priority 2; **built in 2.0.10**), the dyndns2 family and the custom URL; NEXT-NEXT: the rest. Every OPNsense service type is placed in [design/ddns-providers.md](design/ddns-providers.md) |
| 2026-11-24 | owner | The API's network listener set by dmzd itself, not by `systemctl edit dmzd` ("dmzd should be able to rewrite the systemd unit to enable the listener, or it should accept a parameter file that it edits"); found setting up Prometheus on the field unit: `/etc/dmz/api.crt` did not exist because nothing had started the listener | **Done in 1.40.102** (owner, 2026-11-25: "make this part of 1.40"; [Q-API-3](../decision/Q-API-3.md)): `api.listen` in gateway.yml, R-API-14 |
| 2026-11-24 | agent | `dmzctl ha convert` refuses two things a migrated field box has: a LAN with IPv6 (it writes no `ha.vip.lan6`, so its own validation fails) and several LAN zones (it could write `ha.vip.zones`, which the pair supports, R-HA-19) | **Fixed** (1.40.91, `TestConvert_RCLI66_IPv6LANAndFurtherZones`): `ha.vip.lan6` and own IPv6 addresses, `ha.vip.zones` and own addresses for further zones |
| 2026-11-25 | owner | A Layer-2 heartbeat between a shared-WAN pair's underlays on the WAN segment ("a small packet every 100ms that is intended for the peer over shared-ha wan"), possibly in Zig | after M3; decision record [Q-HA-31](../decision/Q-HA-31.md) first (it reverses R-SW-2 and R-SW-3; recommended: opt-in, Go, inside the guard) |
| 2026-11-25 | owner | Say when a command needs root instead of a misleading failure ("kea requires sudo, but report 'Not reachable' when not run with sudo - we should have a better clue that elevated privs are required"). `dmzctl status` prints `DHCP leases n/a (Kea not reachable)` and drops the error (`internal/ctl/status/status.go`, `ActiveLeases`), so a permission denied on Kea's control socket reads like Kea being down; `status` without root also says it cannot read gateway.yml | after M3; one rule for every read-only command (a permission error says "needs root: run with sudo", a missing socket says the service is down), with a test per kind; goes with the sudo finding of the field baseline (section 14) |
| 2026-11-25 | owner | `dmzctl setup` asks whether the box will be watched by Prometheus or driven through MCP, and if so steers the admin to the API ("Setup should ask if we're planning to use prometheus or mcp - and if we are, we should push users to enable the API and use the api for access"): it writes `api.listen` (R-API-14), creates the token, and prints the scrape and `dmz-mcp` settings to use | after M3; setup is in the bring-up path. Field: the unit's Prometheus found no `/etc/dmz/api.crt` because nothing had started the listener (the Q-API-3 row above) |
| 2026-11-25 | owner | Add a second node from the primary's CLI: "we can probably assume that the admin has access to the backup node in arch-pristine state.  We should be able to connect for key details (interfaces), and there should likely be some simple network validation possible ... I want to make secondary host setup as simple as possible without creatign security holes." | Decision record [Q-HA-32](../decision/Q-HA-32.md) first (recommended: `dmzctl ha add` over the admin's ssh, NICs matched by the wire, pass/warn/fail network checks, the secondary brought up with its rollback window); a contract and spec cycle accepted by the owner; rig 1b is the proving shape **Built 2026-11-26 (2.0.6) as `dmzctl ha add`** (shared WAN, dedicated HA NIC; R-CLI-76 to R-CLI-80, [HA-ADD.md](../install/HA-ADD.md)); V15 on the local bed and rig 1b before the field |
| 2026-11-25 | field | `dmzctl dhcp reserve` (and `addr`) on a one-zone **list** `lan:` refuses with "this command works on the mapping form of `lan:` only" and no way out; the field box hit it importing its Kea reservations. Rewriting the list as a mapping by hand is equivalent (the model reads a mapping as a list of one), but is easy to get wrong: the first try dropped the zone's `link: lan0` and moved the NIC from `links:` into the zone (`apply --check` showed the .link file swap) | Accept a one-item list in `dhcp reserve` and `addr` (edit `lan[0]`); on a list of several zones, a `--zone` flag, and a refusal that names the zones and the flag. New tool `tools/kea-reservations.py` turns a Kea config's reservations into `dhcp reserve --no-apply` commands plus one apply |
| 2026-11-25 | field | A self-test check that the LAN router's IPv6 neighbour entry resolves (field: IPv6 through the LAN dead for 1–2 min after a reboot of a VM box; cause the hypervisor bridge's multicast snooping without a querier, outside dmzd) | after M3 (new check). **Done now in docs:** the skill's troubleshooting entry |

## 1. Where the candidate stands

**Update 2026-11-17: master is 1.40.24 and the core rig campaign is done** (everything but torture and soak): runs 485, 486, 489, 491, 496, 507, 511, 513, 514 are green, F G (512, 517) have one failing check each that is not the product (doctor limiter, fixed; an HE pinhole ping, external). See [summaries/2026-11-17-0430.md](summaries/2026-11-17-0430.md). **Push budget: 21 of the fresh 40 used** (count in the memory note). Open: Q-HA-29, Q-PKG-6, the bird unit's sandbox and the gate (summary section 1), the webbs CI job not yet seen on the runner. The paragraphs below are the state at the 1.37.7 candidate.

- Tag `v1.37.7-rc1`; the `release` workflow built a draft with the Arch packages (`dmzd`, `dmzd-tools`, `dmzd-features`, `terraform-provider-dmz`), the static tarballs (amd64, arm64) and `SHA256SUMS`. Not published until the owner presses Publish.
- The four other-distro package jobs (Debian, Ubuntu, Fedora, CentOS) failed: the build containers have no `zig` and the packaging refuses a build without the Kea hook (section 5).
- Rig proof on this build: R both rigs (109/0, 137/0), W/L 461/0, B C D V 526/0, N 179/0 and 228/0, K both rigs clean (K8 fixed by 1.37.7), F/G 244/0, mesh M 137/0, cross-rig X 142/0, single-node lane 90/0 (the last four on 1.37.6). CI on `0f5527b`: green except `netns`, which is allowed to fail.
- To promote: tag `v1.37.7` on the same commit once the items marked **gate** below are done (docs/ci/RELEASING.md).
- **Push budget: 35 of 40 used.** Five pushes are left for the whole next cycle: batch work into whole milestones, no diagnostic pushes (this cycle spent about a third of its pushes on harness probes that a local run could not have shown).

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
| **DDNS switch and control** (owner 2026-11-29, [Q-DNS-13](../decision/Q-DNS-13.md)) **built in 2.0.32** | `ddns: {enabled, names}` (list form still valid), `dmzctl ddns enable/disable`; the apply sends at once (handler `update ddns`), the daemon sends on a WAN address change, AL-DDNS-1, doctor `ddns` (R-DNS-25, R-DNS-27, R-DNS-29, R-DNS-30) | unit tests named in R-DNS-30; field: the next apply on the field unit prints the names |
| **`ha add` carries every secret** (owner 2026-11-29: "ha add should transfer secrets." and "per-node secrets is a core requirements. Other secrets are common across the units."; [report-77](../../bug_reports/report-77.md), R-SEC-47) **built in 2.0.34** | The second box got only the HA secret, the sync key and the tunnel keys (R-CLI-79); on the field unit dmzd-1 had empty `/etc/dmz/ddns/` and `/etc/dmz/he/`, so after a takeover the ddns and HE updates fail. The bundle carries every secret file the secondary's document names (ddns, the HE update password, OSPF keys), compared by sha256 like the rest. | a test of the bundle against a document with ddns, HE and OSPF secrets; bed V-run of `ha add`; field: doctor on the standby shows no `secrets.unset` |
| **A pair CA** (owner 2026-11-29, [Q-SEC-6](../decision/Q-SEC-6.md) B: "I think that a pair CA is the most practical.") | Per-node self-signed API certificates made the Prometheus setup too complicated. The pair gets a CA (key common to both nodes); each node its own key and a certificate signed by it; Prometheus and dmz-mcp trust the CA file. | spec change (R-API-3, R-CLI-79, peer-sync contract), tests naming the R-ids; field: one Prometheus `ca_file` scrapes both nodes |
| **DHCP sent to the VIP raises an alert** (owner 2026-11-29: "Make ti always on, just be sure it doesn't fire on broadcast. Add it to next-relase"; after the field pair's relay still pointed at the old address, now the VIP) | On every HA node with DHCP, always on: input-chain rules that match only **unicast** UDP to port 67 addressed to a LAN VIP (`meta pkttype host ip daddr <VIP> udp dport 67`; a broadcast, to 255.255.255.255 or the subnet broadcast, never matches) and only count, never change the verdict: named counters `dhcp_relay_to_vip` (udp sport 67, a relay agent) and `dhcp_client_to_vip` (sport 68, a client renewing against the VIP), and the sender added to a dynamic set (timeout about 1 h). An alert (new AL-DHCP id, critical (owner 2026-11-29: "Critical is fine."): relayed clients lose their leases) names the sender and both nodes' own addresses (R-DHCP-10, Q-DHCP-4); `dmzctl doctor` lists the senders. Only the node holding the VIP counts. Spec requirement, ALERT-CATALOGUE row, golden change by the golden rules (every HA example with DHCP), DEVIATIONS row. | tests: a relayed unicast to the VIP counts and alerts naming the sender; a client unicast counts as a client; broadcast DHCP (255.255.255.255 and the subnet broadcast) never counts; the rule never drops; the standby counts nothing; bed or rig: a relay pointed at the VIP raises the alert |
| **`dmzctl ha sync push`** (owner 2026-11-30: "We need ha sync push, not API calls.") **built on the branch, for 2.0.37** | The push of the shared sections was only `POST /v1/sync/push` on the API. `dmzctl ha sync push [--window MIN]` calls it on the node's own daemon (root socket), refuses when HA is off, sync is switched off or `admin.peer` is missing (names `ha peer setup`), warns on the BACKUP node (Q-HA-38), prints what was done or where it stopped with the cause and what to do, exits 1 on a failure (R-CLI-87). FIELD-OPERATIONS section 11 and the drift texts name it | TestSyncPush_RCLI87; field: the first push on the linked pair after 2.0.37 |
| **dmz-mcp reads the sync state** (owner 2026-11-30: "dmz-mcp should be able to check the sync state") **built on the branch, for 2.0.37** | `dmz_sync_status`, read only, plan token: HA on, role and VRRP state, the sync switch, the last push and key sync, the peer reachable, the drift (sections that differ, zone keys, builds, skew) and a reading that sends the fix to the primary's `dmzctl ha sync push`, never the standby (R-AI-10). The API grew the read-scope facts it needed: `GET /v1/status` `ha`, `GET /v1/sync/status` `sections`, versions and `skew` (R-API-17); no scope change | TestSyncStatus_RAI10, TestSyncStatus_RAI10_Description, the R-API-17 tests; field: dmz-mcp against each node of the pair |
| **networkd can read the overlay keys** (owner 2026-11-30: "We shold check for this during doctor."; [report-80](../../bug_reports/report-80.md)) **built on the branch** | The package's tmpfiles line reset `/etc/dmz/ha` to 0700 root:root at every boot, so a paired node came up without `wgha0` (Kea and conntrackd looping, keepalived never started). The package now states 0750 root:systemd-network (R-SEC-41, all three packagings; the tools that create the directory agree); every apply puts the overlay key directories and keys right and says what it corrected (R-APPLY-61, the admin overlay keys too); the doctor reports a key networkd cannot read, a missing paired `wgha0` and a tmpfiles line that would reset the directory (R-DOC-10); `ha status` prints a past hold's reason as `off (ended: ...)` (R-SW-13); the overlay wait logs why it gives up (R-SW-43). After the upgrade remove the field override `/etc/tmpfiles.d/dmzd.conf` (FIELD-OPERATIONS section 12) | TestSecretDirs_RSEC41_HADirTraversableByNetworkd, TestNetworkdKeys_RAPPLY61_ApplyCorrectsAccessEveryTime, TestDoctor_RDOC10_NetworkdMustReadTheOverlayKeys, TestStatusShared_RSW13_HoldOffSaysTheHoldEnded; field: reboot the secondary after the upgrade, `wgha0` up, doctor ok |
| ~~**K2**~~ **dropped: Q-DHCP-4 decided A (2026-11-16)**; nothing to build. Original: (Q-DHCP-3, owner 2026-11-15: "that is what we want to try ... scheduled for next release cycle") | An input-path firewall rule redirects udp dport 67 sent to the HA VIP onto the node's own address, so Kea stays on its own address and a role change restarts nothing. Spec (dhcp.md, firewall.md), a named test, goldens by the golden-change rules, R-DHCP-10 relay text. | Tests listed in docs/decision/Q-DHCP-3.md: render, the reply source (a relay must accept a reply from another address; dhcp-helper and, if possible, a real relay), K9 pointed at the VIP on both rigs, a role change in a relayed storm, no break of the input rules or the drop log. |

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

- Remove the stale agent worktrees under `.claude/worktrees/` (about 40 directories) once nothing depends on them.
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
4. **Loop protection (owner requirement):** import only prefixes inside the allowed set, no re-export from one endpoint to another unless declared, max-prefix limits, no 0/0 from a peer unless declared; tests that a two-site and a three-site mesh does not loop.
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

## NEXT-NEXT (after 2.0)

Items the owner placed after NEXT; each is discussed and refined here before it gets a decision record.

| Date | From | Item | Note |
|---|---|---|---|
| 2026-11-26 | owner | Dynamic DNS, the remaining provider families: token-in-URL providers (DuckDNS, FreeDNS, Namecheap, ...), provider REST APIs (DigitalOcean, Gandi, Hetzner, Porkbun, GoDaddy, IONOS, netcup, Azure DNS, ...), RFC 2136 with TSIG | Q-DNS-11's entry form; the list and the schedule in [design/ddns-providers.md](design/ddns-providers.md); NEXT builds Route53, Cloudflare, dyndns2 and the custom URL |
| 2026-11-26 | owner | LLDP support ("for next-next let's add lldp support"; prompted by the field unit's WAN drops, which were the upstream switch's STP BPDUs) | To refine before a decision record: an LLDP agent (lldpd, or a small one in dmzd) per interface; **listen** to learn the neighbours (switch, port, VLAN, management address) for `dmzctl` (a `links` or `doctor` view: which switch port each NIC is cabled to, a cable moved), the metrics (`dmz_lldp_neighbor` info) and `dmz-mcp`; **send** only where asked, LAN zones by default, never the WAN unless set (it names the box, its version and addresses); on an HA pair, both nodes' cabling compared (`ha add`'s wire match could use it); the received LLDP frames then stop counting as `rx_dropped` |
| 2026-11-25 | owner | DNS-01 for Let's Encrypt, Route53 first, then other providers on request | Decided in [Q-SEC-5](../decision/Q-SEC-5.md): NEXT builds HTTP-01, NEXT-NEXT adds DNS-01, sharing the Q-DNS-11 provider clients |
| 2026-11-25 | owner | dmzd asks for the extra packages a feature needs when the feature is turned on ("we could make dmzd request additional packages if the features are enabled.  For instance, loki and grafana-alloy.  Add it to next-next We can discuss and refine the idea there") | To discuss. What exists: the apply already installs the packages a configuration needs (the plan's package step, e.g. Kea when `lan.dhcp` is set; packaging/deps.tsv tiers), `dmzctl features` lists what is on and what it needs (R-AI-7), and `dmzd-features` / `dmzd-prometheus` pull dependencies in as packages. Open points: which features get a package set (log shipping: alloy to a Loki; metrics: `dmzd-prometheus`; others), whether dmzd installs them during the apply or only asks (plan shows them, `apply` installs on confirmation), where the endpoints and credentials live (gateway.yml plus R-SEC-41 secrets), whether a Loki or Grafana server ever runs on the firewall itself (likely not: the box ships to them), and the Debian/RPM names |

## Future development (notes)

- **Revisit NAT reflection (Q-FW-14, owner 2026-11-17).** No hairpin rule is rendered today; internal clients use split DNS. When the NAT policy per zone pair (Q-FW-13) is built, reconsider reflection as one policy line ("zone Z reaches the forward's WAN address", option C) and test a LAN client that has the WAN address hard-coded.
