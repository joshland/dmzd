# Open questions and decisions

The one index of every question escalated to the owner for dmzd, from the formula's records of 2026-10-26/28 and dmzd's own since. Each question has a record
in [decision/](decision/) with the context, the options, the recommendation and, once answered, the owner's words and what they mean. How a question is raised, explained
and decided: [decision/README.md](decision/README.md); new records start from [decision/TEMPLATE.md](decision/TEMPLATE.md). The records live here only: the formula
repository's copies are the history before the move of 2026-10-31.

## Open

Waiting for the owner. "Needs discussion" means the owner asked for more and the explanation is now in the record.

| Id | Status | Question | What is needed |
|---|---|---|---|
| 2026-11-19 | [Q-FW-15](decision/Q-FW-15.md) | The shape of the per-zone NAT policy of Q-FW-13 (keys, defaults, precedence, the HA address); blocks the NAT gap of R-HA-19 | Not decided. A `lan[].nat` with `mode`, `to`, `address` (recommended), B a rule table. |
| 2026-11-16 | [Q-PKG-6](decision/Q-PKG-6.md) | Signing releases: which key signs the Arch repository and the release files, and who holds it | Not decided. A (the registry key, as it is), B (owner-signed SHA256SUMS too), C (own repository key). Recommended: A now, then B. |

## Work lists that are not decisions

- **Formula defects** to fix in the formula, each with a test: the list is in [Q-SCOPE-2](decision/Q-SCOPE-2.md) (decided: fix them; Q-PAR-1: report each as a deviation).
- **Undetermined** (needs a rig run or a test, not a decision):
  - whether `networkctl reload` fails on a first install before networkd runs;
  - whether a SERVFAIL produced with no backend up is logged;
  - the forward-zone SOA health check, which only the rig covers;

## Decided

Q-CORE-1 to 7 are the core questions of 2026-10-26 (the records are in decision/). The rest were answered on 2026-10-27 (five rounds).

| Date | Id | Question | Decision |
|---|---|---|---|
| 2026-11-21 | [Q-WEB-10](decision/Q-WEB-10.md) | How the bootstrap document reaches an unconfigured box | Owner: "q-web-10: option d." Either the installer dialog at the console or webbs mode on the node with a browser from the workstation, the admin's choice; both end in the same document and Terraform-ready check. No ssh drop unless asked. |
| 2026-11-21 | [Q-CLI-15](decision/Q-CLI-15.md) | Recovery as a lifecycle feature: restore points, immediate rollback, emergency access, console MOTD and help topics | Owner: "we want to introduce recovery to this as a lifecycle feature. Terraform handles it's own, all other paths need a recovery method." Restore points (config and state, secrets by reference), `dmzctl host rollback` / `bootstrap rollback`, `dmzctl emergency listen-on` (WAN side only with `--from` and a short expiry); Terraform boxes refuse restore. |
| 2026-11-21 | [Q-WEB-9](decision/Q-WEB-9.md) | The webbs flow's rules: going back, refusals, rollback, one driver, the local-managed route | Owner chose the recommended option of each: back allowed with the import kept and re-validated; DHCP overlap and a pinging planned address refuse, with a named override; live addresses saved and restored on rollback (report-39); one driver at a time, no raw entry; a non-Terraform box applies with `dmzctl apply` (the hand-edit finding is a bug to fix first). |
| 2026-11-21 | [Q-WEB-8](decision/Q-WEB-8.md) | The installer account, the probe login, and webbs mode | Owner: installer is console-only (default password `dmzd`, removed after install, doctor critical alert), a fixed sudoers command list, Go not Python, `dmzctl webbs on` with MOTD (webbs code and pairing code apart) and wall, and a separate read-only `probe` ssh login for the workstation. |
| 2026-11-21 | [Q-WEB-7](decision/Q-WEB-7.md) | Terraform as the primary route: ownership, first push, token, packaging | Owner: "Terraform is a primary route, but not the only route. _IF_ they use terraform, it is supposed to be terraform forever." `managed_by: terraform` marker with refusal and a local `dmzctl unmanage`; first push over the API listener (Q-API-1 A); the admin mints the token; `dmzd-admin` split package. |
| 2026-11-21 | [Q-WEB-3](decision/Q-WEB-3.md) | The takeover renumbers the machine: how to handle the certain loss of a network connection | Owner: "we either accept the takeover (option 1), or try a pivot with a secondary address and test it"; confirmed: detached run now, staged pivot later. Rollback, restore points and emergency access are in Q-CLI-15. |
| 2026-11-20 | [Q-WEB-5](decision/Q-WEB-5.md) | A pair with only a WAN and a LAN NIC: how webbs carries the inter-node HA link | Owner: "when we import the opnsense configs, we still need to be able to set the ha link - since this is a material change from the opnsense configuration." The import writes `ha` from the admin's answers, dedicated NIC or a VLAN on the LAN NIC, with the shared-NIC risk said (B+C). The form flow's VLAN option is still to build. |
| 2026-11-20 | [Q-MIG-4](decision/Q-MIG-4.md) | What the migrated NICs are called on Linux: the *Sense device name (vtnet1) or the role (lan0) | Owner: option C: "q-mig-4: option c". Role names by default (`lan0`, VLAN `lan0v11`), the device name kept in the report, a name field per NIC in step 2 of the import. |
| 2026-11-19 | [Q-SEC-4](decision/Q-SEC-4.md) | Setting a secret from the API and Terraform | Owner: option B, write-only `PUT /v1/secrets/<key>` and write-only `dmz_secret`, secrets never sent down from the firewall, plus a way to see whether each secret has been supplied (`GET /v1/secrets`, `dmzctl secret check`). Built: contract [secret-write](contracts/secret-write.md), R-API-10 to R-API-12, R-SEC-42, R-SEC-43, R-AI-8; no run against a real terraform binary yet. |
| 2026-11-19 | [Q-V6-5](decision/Q-V6-5.md) | The /64 carving rule for `routed:` | Owner: option A with `assign` instead of `auto` ("check out a /64 and keep it"); static IPv4 and IPv6 behind WireGuard are in this release; IPv6 BGP deferred. |
| 2026-11-19 | [Q-VPN-1](decision/Q-VPN-1.md) | A protocols mode for WireGuard | Owner: A now, B in NEXT-RELEASE after the field units are out; per-interface policy, bird stays for hand-configs, loop filtering required. |
| 2026-11-19 | [Q-V6-4](decision/Q-V6-4.md) | Build `wan.ipv6.tunnel.routed`, and with what meaning | Owner: option C (`routed` plus `prefix: auto` plus `assign`), auto by default, explicit LAN prefixes always allowed and winning. The carving rule: Q-V6-5. |
| 2026-11-19 | [Q-WEB-4](decision/Q-WEB-4.md) | How a secret reaches the unit | Owner: the dmzctl CLI by default, never a web form; `--import-secrets` as an opt-in on the OPNsense/pfSense import ("that is a compromise"). |
| 2026-11-20 | [Q-WEB-6](decision/Q-WEB-6.md) | One predictable webbs flow | Owner: option B ("looks nice and accurate"): four enforced steps, Device, Import, Walk the import, Overall review, in the page and the console client; no raw-config expert path unless asked. |
| 2026-11-18 | [Q-PKG-7](decision/Q-PKG-7.md) | Trust model for the Arch registry packages | Forgejo's repository key, certified by the master and shipped in dmzd-keyring, signs registry packages; the hardware release signature stays the stable guarantee; no `.sig` is uploaded to the Arch registry; `dmzd-trusted` is `:5:` (full). Owner: "Approved". |
| 2026-11-18 | [Q-WEB-2](decision/Q-WEB-2.md) | Hand an imported OPNsense config to the webbs provisioning form for review | Option C: webbs edits the whole converted file; webbs places `gateway.yml` and the install offers the initial takeover. Owner: "Idealling pfsense/OpnSense import will be option c (q-web-2)  We are aggressively targetting admins of the *sense for this platform." |
| 2026-11-17 | [Q-FW-14](decision/Q-FW-14.md) | NAT reflection (hairpin) | A now: no reflection rule; split DNS is the answer. Owner: "q-fw-14: A now, add a note for future devleopment that wes hould revisit this." Revisit with the zone-pair NAT policy (Q-FW-13). |
| 2026-11-17 | [Q-FW-13](decision/Q-FW-13.md) | NAT policy: an explicit choice per zone and network, and public addresses in every zone | A NAT policy per zone, applying between any zone and any other zone (masquerade, snat, none = pure routing; default masquerade); a default VIP for NAT per zone; SNAT for specific addresses or subnets. Owner: "q-fw-13: nat policy per zone, which may actaully cause us to nat between any zone and any other zone ...". Reflection is Q-FW-14. Not built yet. |
| 2026-11-17 | [Q-HA-30](decision/Q-HA-30.md) | HA with several LAN zones (needed for the OpnSense pivot: a routing DMZ with 4 BGP peers) | Allowed, with **several VIPs in every zone** (option A, wider). Owner: "q-ha-30: multiple VIPs in every zone should be allowed ...". Deep networks and routing policies behind the firewall; pure routing without NAT and public addresses in every zone are in scope and go to Q-FW-13. Not built yet. |
| 2026-11-17 | [Q-HA-29](decision/Q-HA-29.md) | Does `dmzctl ha rate-reset` work on a VIP pair? | Yes (option A): it works on every HA node. Owner: "q-ha-29: yes". Built in 1.40.28 (`TestRateReset_QHA29_WorksOnAVIPPair`); an apply's own keepalived restart not counting (option C) stays open. |
| 2026-11-16 | [Q-WEB-1](decision/Q-WEB-1.md) | Pair mode for webbs: configure both nodes of a new cluster in one session | Option A (owner): link-local discovery on the chosen listen interface, a separate pairing code per node (UI or console), 3 tries, no crash; both codes are the consent; proof bound to the peer's certificate; secrets later. |
| 2026-11-16 | [Q-RTG-1](decision/Q-RTG-1.md) | Internal BGP in `routing:` and the OPNsense FRR migration | Shape A (`routing.bgp`); HA H2 (both nodes speak BGP, the standby is less preferred), marked for intense rig work on cli1, cli2 and sa-cli with remote netns; migrator only for what a fixture tests, clear warnings for the rest, no auth tokens ever. |
| 2026-11-16 | [Q-API-2](decision/Q-API-2.md) | A web configurator for bootstrap and first configuration: scope, and how it is reached | Owner: `webbs` on the proposed box, regular user, port 8444, standalone and both HA shapes, first configuration only, one-time code typed by hand, validation, offers the install (sudo on the CLI). Open: the listen address (recommended: 127.0.0.1 with an SSH forward). |
| 2026-11-16 | [Q-RTG-3](decision/Q-RTG-3.md) | BIRD: native, and optional | Owner: "bird should be native but not required for operation. Routing protocols are a natural part but entirely acceptable to skip". With `routing:` and no `bird:` block dmzd renders BIRD's main configuration and runs it (R-RTG-11); with a `bird:` block the operator's file stays; with neither, no BIRD. |
| 2026-11-16 | [Q-RTG-2](decision/Q-RTG-2.md) | A BGP neighbor the firewall would block | Option A (owner: "Let's take 1/A for now"): a neighbor on no attached network needs `via: <zone|wan>` or `connect_only: true`, else a validation error; the rule is derived otherwise. Doctor validation (AL-RTG-2) and `dmzctl test bgp.admitted` added on the owner's word; GTSM is not decided yet. |
| 2026-11-16 | [Q-MIG-3](decision/Q-MIG-3.md) | Migrating a pfSense config, and posting an OPNsense or pfSense config into webbs | pfSense: option C, built as R-MIG-11 (owner supplied the export; read as "pfsense must be in the next release"); posting: the CLI stays, webbs never uploads the file, WebAssembly in the browser (R-WEB-16). |
| 2026-11-16 | [Q-DHCP-4](decision/Q-DHCP-4.md) | K2 (DNAT of the VIP) does not work with Kea's raw sockets | Option A (owner: "we must answer consistently"): no K2; Kea keeps raw sockets; relays point at each node's own address, which is documented as required. Raw and udp are equal for relayed clients; udp cannot serve direct clients. |
| 2026-11-15 | [Q-DHCP-3](decision/Q-DHCP-3.md) | Kea and the VIP | K2 (owner: "that is what we want to try"): a firewall rule maps udp 67 to the VIP onto the node's own address; Kea is unchanged. Scheduled for the **next release cycle**, not built. The `ip_nonlocal_bind` default (option A) is not changed by this answer and is to be confirmed when K2 is built. |
| 2026-11-14 | [Q-DNS-10](decision/Q-DNS-10.md) | Lease throughput and lease-name lag under a DHCP storm: how does Kea tell the names daemon? | The Zig `kea-leaselink` hook of leaselinkd (branch `dmz-leased`) replaces the Go child, updated to dmzd's event API (owner: "if we're going to depend upon the hook, we need to integrate the zig hook into this"). Needs the source location. |
| 2026-11-13 | [Q-DHCP-2](decision/Q-DHCP-2.md) | Remote (relayed) subnets: how does a DUT get a Kea subnet for a relay it has no interface on? | Option A: a schema 2 `lan[].dhcp.relay_subnets` key (owner: "q-dhcp-2: option a"). Built (1.36.0): R-DHCP-10 to R-DHCP-12, R-CFG-52, R-VAL-442; phase K runs the relayed storm (K9, not yet run on the rig). |
| 2026-11-13 | [Q-HA-27](decision/Q-HA-27.md) | A schema 2 HA pair without ha.sync_key_file: require it or default it? | Option B: required in every schema 2 pair (R-VAL-441); no default path. The three VIP reference examples now name it. |
| 2026-11-13 | [Q-HA-26](decision/Q-HA-26.md) | Does the key ha.link.mode survive now that v4 is gone? | Option B: the key is removed and refused ("this key is gone"), in a release of its own after the rig configs and docs stop writing it. |
| 2026-11-13 | [Q-HA-28](decision/Q-HA-28.md) | What do Kea HA and conntrackd render while the overlay is not up? | Option Z: as X (HA address until the overlay is active), and the standby's Kea is held out of service until paired. Order against the Kea gate (rig L8) not answered; recommendation stands (after). |
| 2026-11-13 | [Q-HA-25](decision/Q-HA-25.md) | What does a tripped role-change limiter do in a VIP pair? | Option A: alarm only (AL-HA-30, counter persists, `dmzctl ha rate-reset` clears it); nothing is held. No code change. |
| 2026-11-13 | [Q-NET-5](decision/Q-NET-5.md) | F-1: CAKE shaping on the WAN and line-speed help | Owner: "I think that your defaults are reasonable"; shaping optional, `wan.shaping {down, up}`, IFB ingress, HA active node shapes; `shaping measure` and `setup` deferred to F-15, autorate F-14. |
| 2026-11-13 | [Q-TIME-1](decision/Q-TIME-1.md) | Time management on the host: NTP service and defaults | Owner: chrony; defaults pool plus time.cloudflare.com, `time` schema key, DHCP option 42 by default with override; amended: time service cannot be disabled, only `time.servers` overridden; per-zone client time service may be off (no option 42 rendered, no validation against admin DNAT or a manual option 42); HA peer clock drift is an error, measured from a time token in the HA frames; rig sources clic, cliw, sa-isp. |
| 2026-11-13 | [Q-HA-24](decision/Q-HA-24.md) | HA with a bird WAN: lift the schema 2 refusal and move the reference to schema 2 | "bird remains untested ad unvetted, it must be moved to schema-2, and we will eventually implement it". The refusal is lifted, schema 1 HA has no exception, `gateway-bird-ha` is schema 2 (1.34.15). |
| 2026-11-13 | [Q-NET-4](decision/Q-NET-4.md) | dmzctl doctor MTU checks and the internet target | "q-net-4: we should suggest 8.8.8.8 and 1.1.1.1", then "e.g. option b": option B, the built-in default targets are 8.8.8.8 and 1.1.1.1 (probed only when doctor runs); `doctor.mtu_target` overrides, empty switches it off; local probes always. |
| 2026-11-13 | [Q-RIG-3](decision/Q-RIG-3.md) | Rig VLAN path (V) and hostb conntrack entries (W) | "1. yes, close q-rig-3", with "log the conntrack problem in an intermittent log - we treat it as 'fixed' until we see it again". V passed in run 247 (147 PASS, 0 FAIL); W is entry I-1 in [docs/INTERMITTENT.md](INTERMITTENT.md). |
| 2026-11-12 | [Q-HA-23](decision/Q-HA-23.md) | Link-local for every HA pair: what signs a classic pair's hello, who runs its guard, what do schema 1 documents do? | A (a VIP pair gets the sync key; the guard runs in every pair) and Y (schema 1 HA is refused; the six HA examples move to schema 2). Work: A-2 first, then S-7 step 2 and the golden update. |
| 2026-11-12 | [Q-HA-22](decision/Q-HA-22.md) | How does a classic VIP pair pair its nodes, and what is rendered before it has? | Use IPv6 link-local for VIP-HA and shared-HA both and remove the division: no `v4` mode, one pairing and overlay path. Spec change and golden updates follow (S-7, R-SW-43). |
| 2026-11-12 | [Q-API-1](decision/Q-API-1.md) | How does a remote client reach the API when no firewall rule admits the listener? | A, for now: an `api` service in `lan_to_local` only, rendered when listed, off by default (no golden changes). B (SSH transport) later. |
| 2026-11-12 | [Q-VAL-10](decision/Q-VAL-10.md) | Carry out Q-VAL-3 (pinholes against every zone)? | Yes (A): `firewall.inbound[].to` is checked against every zone's prefix; the golden error case lost its first line; 1.34.5 (R-VAL-367). |
| 2026-11-12 | [Q-HA-16](decision/Q-HA-16.md) | Flap handling on every interface | A (damping) with B's hold-up as entry, a max-suppress cap, per-class defaults, and a role-change rate limit as a second requirement; a rig phase covers it. Spec R-HA-25 planned. |
| 2026-11-12 | [Q-HA-14](decision/Q-HA-14.md) | Which addresses does the Kea HA peer URL use, and how does each overlay-dependent piece fail? | Inner addresses in every pair (Q-HA-17); Kea option (a), guard-gated takeover (2026-11-10); `overlay: false` is removed, no deprecation (2026-11-12). Work in S-7 and A-2. |
| 2026-11-11 | [Q-DIAG-1](decision/Q-DIAG-1.md) | A diagnostic report tool with an anonymize mode | `dmzctl diag [--anonymize]`: hardware, counters, CPU history, interrupts, sysctls; leak scan fails closed (R-CLI-41 to 43, planned; docs/design/diag-report.md). |
| 2026-11-11 | [Q-LOG-2](decision/Q-LOG-2.md) | Odd-signal detection and reporting through the MCP | Future plan (docs/old-docs/design/odd-signals.md): detectors over the event log, MCP tools to list, package and label signals; not built. |
| 2026-11-11 | [Q-LOG-1](decision/Q-LOG-1.md) | A firewall event log | Future plan (docs/design/event-log.md): in-memory ring, JSON lines, Loki through alloy as the home; not built. |
| 2026-11-11 | [Q-HA-21](decision/Q-HA-21.md) | One failover-readiness report for both HA modes | Approved: same fields in both modes, replication lag included. |
| 2026-11-11 | [Q-APPLY-11](decision/Q-APPLY-11.md) | Expiry on runtime switches | Optional --for on monitor and dns override; ha maintenance never auto-reverted, alert after a default time; schedulable maintenance with gates. |
| 2026-11-11 | [Q-APPLY-12](decision/Q-APPLY-12.md) | Impact class in the plan | Do the best; classes provisional, hardened on real cases. |
| 2026-11-11 | [Q-FW-12](decision/Q-FW-12.md) | SNAT with static port mappings | Option A: a per-entry static-port option; the source port is kept while free (collisions remap); spec R-NAT-6, not built. |
| 2026-11-10 | [Q-HA-17](decision/Q-HA-17.md) | Authenticate Kea HA and conntrackd on the HA link (re-open SR-008)? | Option A, with the WireGuard overlay in every HA pair (classic VIP pairs too); Kea HA and conntrackd on the inner addresses, their native ports closed. |
| 2026-11-10 | [Q-FW-11](decision/Q-FW-11.md) | What does the hold ruleset admit for ssh, and with what limits? | Option C. Default `lan`; WAN ssh in hold metered per source; per-source ICMP/ND limits. |
| 2026-11-10 | [Q-HA-18](decision/Q-HA-18.md) | One HA authority: does the guard decide for every component in both HA modes? | Option A. The guard, a separate process, decides for every component in both modes. |
| 2026-11-10 | [Q-HA-19](decision/Q-HA-19.md) | Which dmzd versions may run together in a pair? | Option A. Protocol version, N/N-1 window, drift alarm held back during skew, backup-first upgrade. |
| 2026-11-11 | [Q-SEC-3](decision/Q-SEC-3.md) | Where do the confined secret files live, and who moves the goldens? | Option A: per-kind directories (`/etc/dmz/ha/`, `peer/`, `he/`, `ospf/`); the package migrates existing files at install. |
| 2026-11-10 | [Q-CFG-8](decision/Q-CFG-8.md) | Integers as hostnames and hostname labels | Numeric names are valid but must be quoted strings; a bare integer stays refused (Q-CFG-3). |
| 2026-11-10 | [Q-CFG-7](decision/Q-CFG-7.md) | Are YAML anchors and aliases allowed in gateway.yml? | Option A. Anchors, aliases and merge keys are refused. |
| 2026-11-10 | [Q-HA-20](decision/Q-HA-20.md) | Should the pairing code resist an attacker who can choose keys? | Option A. Commit-then-reveal pairing; the code covers both keys and both nonces. |
| 2026-11-10 | [Q-APPLY-10](decision/Q-APPLY-10.md) | Should `dmzctl apply`, `edit`, `host`, `vpn key` go through the daemon's socket? | Option A. Plain `apply` and `edit` go through the daemon with a confirm (`--confirm-now` for scripts); the rest stays in-process, locked. |
| 2026-11-10 | [Q-DNS-8](decision/Q-DNS-8.md) | Which DNS names may a LAN client claim through its DHCP hostname? | Option A. Denylist (`wpad`, `isatap`, `localhost`, static names, admin list); a name stays with its MAC until the lease ends. |
| 2026-11-10 | [Q-SEC-2](decision/Q-SEC-2.md) | Is the `apply` scope meant to be less than root? | Option A: an `admin` scope above `apply` for peers, overlay keys, the broker URL and `*_file` keys; `*_file` paths confined; key export peer-only and audited. |
| 2026-11-09 | [Q-CFG-6](decision/Q-CFG-6.md) | Is the JSON Schema the standard for null and typing? | Yes; null is refused everywhere (open to argument). |
| 2026-11-09 | [Q-DNS-7](decision/Q-DNS-7.md) | Do lease renewals stay in the names daemon's events? | Yes, renewals stay. |
| 2026-11-09 | [Q-LEASE-7](decision/Q-LEASE-7.md) | Is the witness optional, built as its own binary? | Optional, built now; the package and the binary are `dmzd-witness`. |
| 2026-11-09 | [Q-HA-15](decision/Q-HA-15.md) | How do the VRRP password and the sync key rotate? | Option B, and only with the backup node in maintenance, enforced by the tool. |
| 2026-11-09 | [Q-REPO-3](decision/Q-REPO-3.md) | Rename the 'Generated by dmz-formula' banner? | Option A: rename everywhere in one release; the banner is the single word `dmzd`. |
| 2026-10-26 | [Q-CORE-1](decision/Q-CORE-1.md) | What is dmzd's first milestone? | Parity is the first milestone. |
| 2026-10-26 | [Q-CORE-2](decision/Q-CORE-2.md) | Which input document does the parity milestone read? | Schema v1 is the parity input; its JSON Schema is `docs/spec/gateway.schema.json`. |
| 2026-10-26 | [Q-CORE-3](decision/Q-CORE-3.md) | How does dmzd apply network state? | dmzd writes the networkd files the formula writes and reloads networkd as the role does (R-APPLY-48). |
| 2026-10-26 | [Q-CORE-4](decision/Q-CORE-4.md) | What becomes Go, and what are the programs called? | `dmzd` (Go) absorbs the HA guard; the CLI stays `dmzctl`; `dmz-client` is ported to Go; hook scripts stay shell; dmz-leased stays Zig. |
| 2026-10-26 | [Q-CORE-5](decision/Q-CORE-5.md) | How is validation specified? | Error goldens are the validation contract (93 cases in `tests/golden_errors/`, every R-VAL rule covered). |
| 2026-10-26 | [Q-CORE-6](decision/Q-CORE-6.md) | Which HA features does dmzd build first? | The single-ip lease is core (spec now, built in dmzd only); the witness is core-optional; the watchdog is later. |
| 2026-10-26 | [Q-CORE-7](decision/Q-CORE-7.md) | Smaller scope calls: platform, BIRD, multi-WAN | Arch Linux only; BIRD in the first tier; multi-WAN later. |
| 2026-10-27 | [Q-ALERT-1](decision/Q-ALERT-1.md) | Which channels dmzd pushes alerts to | Webhook and e-mail for now; to be refined. |
| 2026-10-27 | [Q-APPLY-1](decision/Q-APPLY-1.md) | The rollback timer | 5-minute default (1 to 60); every apply arms it; clients confirm over a new connection; a second apply waits. |
| 2026-10-27 | [Q-APPLY-2](decision/Q-APPLY-2.md) | What the snapshot contains | Owned files, files written outside the plan, unit states; never roll back generated keys. |
| 2026-10-27 | [Q-APPLY-3](decision/Q-APPLY-3.md) | An unconfirmed apply across a reboot | Roll back at boot. |
| 2026-10-27 | [Q-APPLY-4](decision/Q-APPLY-4.md) | HA pairs: per-node or coordinated apply | Per node at parity; coordination is later. |
| 2026-10-27 | [Q-APPLY-5](decision/Q-APPLY-5.md) | What goes into the plan hash | The document, the rendered plan with the dmzd version, and only the observed facts the diff read; no expiry by age. |
| 2026-10-27 | [Q-APPLY-6](decision/Q-APPLY-6.md) | Management-device detection | The API client's address, overridable by an explicit management-interface setting. |
| 2026-10-27 | [Q-APPLY-7](decision/Q-APPLY-7.md) | The "tools" step | The dmzd package replaces it. |
| 2026-10-27 | [Q-APPLY-8](decision/Q-APPLY-8.md) | Apply-engine defects | Fix all four in dmzd, and in the formula where cheap. |
| 2026-10-27 | [Q-CFG-1](decision/Q-CFG-1.md) | YAML 1.1 or 1.2? | dmzd loads `gateway.yml` v1 with YAML 1.1 semantics. |
| 2026-10-27 | [Q-CFG-2](decision/Q-CFG-2.md) | Null values | A null value is an error at every key, in the formula and in dmzd (a deviation per Q-PAR-1). |
| 2026-10-27 | [Q-CFG-3](decision/Q-CFG-3.md) | Non-strings and truthiness | String keys accept only strings; boolean keys accept only true and false. |
| 2026-10-27 | [Q-CLI-1](decision/Q-CLI-1.md) | argparse prefix abbreviations | Go `dmzctl` accepts unique prefixes of long options. |
| 2026-10-27 | [Q-CLI-2](decision/Q-CLI-2.md) | `dmz-setup` in the dmzd era | A builder that keeps keys it does not ask about; warn in the formula now. |
| 2026-10-27 | [Q-CLI-3](decision/Q-CLI-3.md) | Lenient enrolment blob decoding | JSON integers only and fixed texts (a deviation). |
| 2026-10-27 | [Q-CLI-4](decision/Q-CLI-4.md) | dmzctl in-process or an API client | in-process now, API long term, local stays an option for root on the node |
| 2026-10-27 | [Q-CLI-5](decision/Q-CLI-5.md) | `dmz-setup --edit`, no HA | `enabled: false` and keep the rest; `--purge-ha` removes it |
| 2026-10-27 | [Q-CLI-6](decision/Q-CLI-6.md) | `--edit` and several LAN zones | required eventually; refused with a message until then |
| 2026-10-27 | [Q-CLI-7](decision/Q-CLI-7.md) | new HA secret on every `--edit` of the primary | keep it |
| 2026-10-27 | [Q-CLI-8](decision/Q-CLI-8.md) | request commands with an invalid config | refuse |
| 2026-10-27 | [Q-CLI-9](decision/Q-CLI-9.md) | small differences of the Go CLI and daemons | logged in DEVIATIONS.md |
| 2026-10-27 | [Q-CLI-10](decision/Q-CLI-10.md) | `dmzctl status` when a tool is missing | show what can be shown, with a `! <tool> not available` line per missing tool |
| 2026-10-27 | [Q-CLI-11](decision/Q-CLI-11.md) | `vpn explain --from` outside the peer's networks | refuse; `--from` joins R-CLI-28 |
| 2026-10-27 | [Q-DHCP-1](decision/Q-DHCP-1.md) | Kea subnet ids follow zone order | Stable subnet ids, derived from the subnet so relayed remote subnets fit too (Q-FEAT-2). |
| 2026-10-27 | [Q-DNS-1](decision/Q-DNS-1.md) | The apex of a registering domain gets NXDOMAIN | Answer NODATA at the apex. |
| 2026-10-27 | [Q-DNS-2](decision/Q-DNS-2.md) | Hosts behind a site tunnel and the dnsdist ACL | Serve remote hosts by default; dnsdist admits any source; firewall policy is the only control. |
| 2026-10-27 | [Q-DNS-3](decision/Q-DNS-3.md) | dnsdist before the first reload uses its default ACL | A loopback-only ACL in `dnsdist.conf`, including `::1`. |
| 2026-10-27 | [Q-DNS-4](decision/Q-DNS-4.md) | dmz-leased integration gaps | Plan the formula side together with the dmz-leased branch. |
| 2026-10-27 | [Q-DNS-9](decision/Q-DNS-9.md) | A failed live reload leaves `gateway.yml` edited (was numbered Q-DNS-5; the id collided with the lease-names record, rebuilt 2026-11-10) | Roll both back. |
| 2026-10-27 | [Q-FEAT-1](decision/Q-FEAT-1.md) | Static extra WAN addresses on a DHCP WAN | Allowed as an admin override (warning); the DHCP address is the golden path; WAN addressing becomes explicit address providers. |
| 2026-10-27 | [Q-FEAT-2](decision/Q-FEAT-2.md) | DHCP for remote subnets through relays | Later tier, probably Next. |
| 2026-10-27 | [Q-FEAT-3](decision/Q-FEAT-3.md) | LAN IPv6: the admin chooses whether and from where | `none`, `tunnel` or `provider` per zone; provider = DHCPv6-PD; NAT66 only as an explicit fallback; tier Core. |
| 2026-10-27 | [Q-FEAT-4](decision/Q-FEAT-4.md) | An automatic WireGuard admin network between the nodes | The pair's control plane, Core tier; HA signals stay native; peer proxying, not redirects; admin roadwarriors as a VPN tunnel role; Tailscale later. |
| 2026-10-27 | [Q-FW-1](decision/Q-FW-1.md) | The lock-out guard has holes | One rule: unless `allow_lockout` is set, at least one zone admits ssh. |
| 2026-10-27 | [Q-FW-2](decision/Q-FW-2.md) | `hold_ssh: lan` with a shared WAN admits ssh on the underlay | Security fix in the formula now: the hold ruleset's WAN group includes the underlay. |
| 2026-10-27 | [Q-FW-3](decision/Q-FW-3.md) | HA port forwards match only some WAN VIPs | Match every WAN-side shared address, never a LAN-side one. |
| 2026-10-27 | [Q-FW-4](decision/Q-FW-4.md) | `vpn explain` disagrees with nft | Make nft and `explain` agree in dmzd; add `explain --from IP`. |
| 2026-10-27 | [Q-FW-5](decision/Q-FW-5.md) | A peer policy without `egress_ip` NATs to the VIP | Keep the behaviour; document it in R-VPN. |
| 2026-10-27 | [Q-FW-6](decision/Q-FW-6.md) | The namespace MSS clamp | Align it with the main ruleset. |
| 2026-10-27 | [Q-FW-7](decision/Q-FW-7.md) | explain NAT line; R-VPN-26 case 1 in the renderer | explain follows the rules; renderer follows the reference until parity, then dmzd changes it |
| 2026-10-27 | [Q-HA-1](decision/Q-HA-1.md) | `preempt: false` keeps the maintenance weight at -80 | Weight 0 for maintenance with `nopreempt`, then a rig test. |
| 2026-10-27 | [Q-HA-2](decision/Q-HA-2.md) | HA with a bird WAN | Refuse it until rig-tested; see Q-SCOPE-1. |
| 2026-10-27 | [Q-HA-3](decision/Q-HA-3.md) | WireGuard keys are not copied to the HA peer | dmzd syncs tunnel keys over the HA channel (not in the formula). |
| 2026-10-27 | [Q-HA-4](decision/Q-HA-4.md) | How traffic reaches and leaves the standby on a shared WAN | Option (a): a default route via the LAN VIP while standby; tried first, revisited if poor. |
| 2026-10-27 | [Q-HA-5](decision/Q-HA-5.md) | guard control socket on exit; the reload race | leave the socket; race fixed |
| 2026-10-27 | [Q-LEASE-1](decision/Q-LEASE-1.md) | Two nodes, no witness: what does a healthy active node do when the standby stops granting the lease? | Option (b): keep the WAN while the LAN shows life (R-SW-28); a witness removes the LAN-split case. |
| 2026-10-27 | [Q-LEASE-2](decision/Q-LEASE-2.md) | What runs the witness? | Both: a small standalone `dmz-witness` that runs anywhere, and the same code inside any dmzd. |
| 2026-10-27 | [Q-LEASE-3](decision/Q-LEASE-3.md) | Lease constants and transport | Signed UDP for heartbeat and lease, HTTP for lease copy and takeback; `L` 1 s, `R` 200 ms, `G` 0.5 s as starting values. |
| 2026-10-27 | [Q-LEASE-4](decision/Q-LEASE-4.md) | Does the 11.13 open list stay open for parity? | Port it as built; teardown comes with dmzd's stale removal; the standby's own internet route is next; config sync waits for the API. |
| 2026-10-27 | [Q-LEASE-5](decision/Q-LEASE-5.md) | May a pair use several witnesses at once? | No: one witness per pair; `dmz-witness` runs on several platforms; its availability is alerted (docs/ALERT-CATALOGUE.md). |
| 2026-10-27 | [Q-LEASE-6](decision/Q-LEASE-6.md) | With one witness, what happens while the witness is down? | Never a WAN outage; automatic failover is impossible and dmzd warns; admin can force a takeover; missing alert plumbing is a loud warning, not a refusal ("enough rope"). |
| 2026-10-27 | [Q-MIG-1](decision/Q-MIG-1.md) | v1 to v2 migration: a Python importer or a dmzd migration? | A dmzd migration with golden tests. |
| 2026-10-27 | [Q-NET-1](decision/Q-NET-1.md) | LAN zones 2..n get no link-name preflight | Preflight and rename every zone. |
| 2026-10-27 | [Q-NET-2](decision/Q-NET-2.md) | A bond mode or bridge option change is never applied | Recreate the device on any `.netdev` change. |
| 2026-10-27 | [Q-NET-3](decision/Q-NET-3.md) | A bridge member's stray `untagged` VLAN | Refuse it. |
| 2026-10-27 | [Q-PAR-1](decision/Q-PAR-1.md) | Does dmzd reproduce formula bugs for parity, or fix them? | Bugs are fixed, never copied; each fix is reported as a deviation in its spec file. |
| 2026-10-27 | [Q-PKG-1](decision/Q-PKG-1.md) | the apply engine on other distributions | Arch only until the next phase; container builds in the order Fedora, Ubuntu, Debian, CentOS |
| 2026-10-27 | [Q-REPO-1](decision/Q-REPO-1.md) | Where does the Go code live? | A separate repository in the Firewallers Forgejo organization, at `../dmzd`, pinning this repo's goldens; the owner moves the rig runners before dmzd rig runs. |
| 2026-10-27 | [Q-REPO-2](decision/Q-REPO-2.md) | Under what licence is dmzd published? | `GPL-2.0-only` to start, re-evaluated later. |
| 2026-10-27 | [Q-RIG-1](decision/Q-RIG-1.md) | What must a rig management interface do? | A management NIC per DUT with the six goals in the record; the owner configures Proxmox. |
| 2026-10-27 | [Q-RIG-2](decision/Q-RIG-2.md) | where the dmzd rig harness lives | in the formula's harness behind an `impl` switch (the owner allows editing it) |
| 2026-10-27 | [Q-SCOPE-1](decision/Q-SCOPE-1.md) | HA with a bird WAN has never run on the rig: test it or refuse it? | Refuse HA with a bird WAN until a rig run passes. |
| 2026-10-27 | [Q-SCOPE-2](decision/Q-SCOPE-2.md) | Formula bugs found during the spec work: fix in the formula, or only in the port? | Fix them in the formula, with tests; each is a reported deviation. |
| 2026-10-27 | [Q-SEC-1](decision/Q-SEC-1.md) | One rule for secret file modes | One rule: secrets are root-owned with no group or other bits; the dnsdist console key is the one exception (root:dnsdist 0640). |
| 2026-10-27 | [Q-V6-1](decision/Q-V6-1.md) | 6in4 on a DHCP WAN is recreated by every apply | Do not re-point a tunnel whose local is `any`. |
| 2026-10-27 | [Q-V6-2](decision/Q-V6-2.md) | HA with 6in4: the HE update runs on both nodes | Security/availability fix in the formula: master-only timer and `myip=<WAN VIP>`. |
| 2026-10-27 | [Q-V6-3](decision/Q-V6-3.md) | A private 6in4 address behind NAT gives no warning | Add the warning. |
| 2026-10-27 | [Q-VAL-1](decision/Q-VAL-1.md) | An empty file | One loader; an empty file gives the same errors in every entry point. |
| 2026-10-27 | [Q-VAL-2](decision/Q-VAL-2.md) | Validation raises instead of reporting | Every wrong type is a normal `<path>: <text>` error, in the formula and in dmzd. |
| 2026-10-27 | [Q-VAL-3](decision/Q-VAL-3.md) | Multi-LAN pinholes | A pinhole may target any LAN zone's prefix. |
| 2026-10-27 | [Q-VAL-4](decision/Q-VAL-4.md) | HA with a SLAAC WAN | Allowed on purpose as node-only IPv6 (LAN without IPv6); LAN IPv6 and its source are the admin's choice (Q-FEAT-3). |
| 2026-10-27 | [Q-VAL-5](decision/Q-VAL-5.md) | `ha.wan` not a mapping hides errors | Report them. |
| 2026-10-27 | [Q-VAL-6](decision/Q-VAL-6.md) | The 6in4 `local_ipv4` is not checked | Check that it is unicast and a WAN address. |
| 2026-10-27 | [Q-VAL-7](decision/Q-VAL-7.md) | `wan.secondary` with a DHCP WAN | Refuse it now; static extra addresses on a DHCP WAN raised as Q-FEAT-1. |
| 2026-10-27 | [Q-VAL-8](decision/Q-VAL-8.md) | Duplicate `to_local` entries | Refuse duplicates. |
| 2026-10-27 | [Q-VAL-9](decision/Q-VAL-9.md) | Name collisions after normalisation | Validate normalised names for collisions and interface-name lengths. |
| 2026-10-31 | [Q-HA-6](decision/Q-HA-6.md) | Should the BACKUP node keep site-to-site WireGuard peers quiet, so the partner does not follow the backup's address? | Option A: the VRRP MASTER holds the site peers (schema v2, dmzd only; DEVIATIONS.md) |
| 2026-10-31 | [Q-HA-7](decision/Q-HA-7.md) | A road-warrior client does not re-handshake with the new HA master: who restarts it? | Option A: `dmz-client watch` restarts a stalled handshake; more defects are triaged from real-world testing |
| 2026-11-02 | [Q-HA-8](decision/Q-HA-8.md) | How are WireGuard keys kept equal between the HA nodes? | Node keys stay manually rotated for now; site-to-site and road-warrior keys sync automatically between the HA nodes (refines Q-HA-3) |
| 2026-11-02 | [Q-APPLY-9](decision/Q-APPLY-9.md) | A dropped virtual link is waited for before networkd is reloaded | dmzd only: reload networkd before the wait (1.14.6). The formula is no longer changed. |
| 2026-11-03 | [Q-FW-8](decision/Q-FW-8.md) | Traffic accounting for the site tunnels | Per-tunnel named counters on the forward path, opt-in (`performance.tunnel_counters`), exported as dmz_nft_counter_*; dmzd only (1.16.0) |
| 2026-11-02 | [Q-CLI-14](decision/Q-CLI-14.md) | dmzctl doctor: a baseline health check of the HA behaviour, with alerts | Read-only `dmzctl doctor` with the alert exit codes; a key mismatch raises AL-HA-11 and is fixed by hand |
| 2026-10-31 | [Q-CLI-12](decision/Q-CLI-12.md) | `dmzctl bootstrap`: what does it cover | node + HA pair, on top of `dmzctl host`; every step skips if done, every change backed up first |
| 2026-10-31 | [Q-CLI-13](decision/Q-CLI-13.md) | `dmzctl bootstrap`: how the HA secret and shared keys reach the secondary | pairing token (no secret in it) + SSH with the host key pinned to the token's fingerprint |
| 2026-10-31 | [Q-PKG-2](decision/Q-PKG-2.md) | where the downloadable builds live | release attachments, the Arch registry and the generic registry (all three) |
| 2026-10-31 | [Q-PKG-3](decision/Q-PKG-3.md) | what approving a build means | a draft release the owner publishes |
| 2026-11-03 | [Q-HA-9](decision/Q-HA-9.md) | IPv6 link-local as the transport layer of a shared-ha pair | Opt-in mode: native LL discovery and heartbeat, WireGuard over LL, ULA inside; keepalived stays (future: docs/old-docs/design/future-dmzd-keepalive.md). |
| 2026-11-03 | [Q-HA-10](decision/Q-HA-10.md) | Pairing step for a shared-ha pair over link-local | Option B: compare a short code on both consoles and confirm, inside `dmzctl bootstrap`; the result is stored as the pin. |
| 2026-11-03 | [Q-CFG-4](decision/Q-CFG-4.md) | Where does sysctl management live? | In the gateway.yml schema (v2 first). |
| 2026-11-05 | [Q-MIG-2](decision/Q-MIG-2.md) | An OPNsense migrator: what it reads, what it writes, what it refuses to guess | Option A as recommended; output is schema v2 (Q-CFG-5). |
| 2026-11-05 | [Q-FEAT-5](decision/Q-FEAT-5.md) | Remote subnets reached through routes | Option A (static `routes:` v2) plus BIRD/OSPF with route filters for internal routing; remote subnets as zones (B) is a coming design. |
| 2026-11-05 | [Q-FW-9](decision/Q-FW-9.md) | Inbound DNAT and outbound SNAT: what the rules can say | Option A (needs Q-FEAT-5); no 1:1 NAT. |
| 2026-11-05 | [Q-FW-10](decision/Q-FW-10.md) | Static source-port mappings for sensitive outbound behaviour | Option B: `static_ports` on named ports of a SNAT rule. |
| 2026-11-05 | [Q-CFG-5](decision/Q-CFG-5.md) | Schema v2 is the standard | New files and generated output are v2; v1 stays readable as legacy input. |
| 2026-11-05 | [Q-AI-1](decision/Q-AI-1.md) | AI assistance: a gateway.yml skill, an MCP server, and how secrets stay away from the model | Option A, approved 2026-11-06: skill + `dmz-mcp` (user process, plan-scope token) + `dmzctl secret` + `dmzctl diagram`; the model never sees a secret. |
| 2026-11-05 | [Q-REMOTE-1](decision/Q-REMOTE-1.md) | Running dmzctl remotely: transport and authentication | Option C, as recommended (decided 2026-11-05). |
| 2026-11-05 | [Q-PKG-4](decision/Q-PKG-4.md) | A dmzd-tools package for the operator's workstation | Option A, as recommended (decided 2026-11-05). |
| 2026-11-05 | [Q-DNS-5](decision/Q-DNS-5.md) | Lease names for dnsdist (dmz-leased): port it to Go, or ship the Zig daemon | Option B, decided 2026-11-05: ported to Go and part of dmzd. |
| 2026-11-05 | [Q-HA-11](decision/Q-HA-11.md) | DHCP and DNS-registration settings of a zone are not kept equal between the HA nodes | Option A (key-level zone sync) plus a doctor check (C), decided 2026-11-06; a pair with unequal zone settings is refused. |
| 2026-11-08 | [Q-RT-1](decision/Q-RT-1.md) | May a static route's destination network be a legal source on its LAN (anti-spoof)? | Yes (option A): the route's IPv4 network joins that LAN's allowed sources; other LANs unchanged (dmzd only, 1.24.4). |
| 2026-11-08 | [Q-DNS-6](decision/Q-DNS-6.md) | Lease names: how the daemon learns leases and what it costs | Events only: one lease event, several sources (local hook, lease-directory watch, an endpoint for an external DHCP server, peer forward), a live dnsdist table, small systemd and Go limits, no periodic checks once the watch is proven. |
| 2026-11-09 | [Q-HA-12](decision/Q-HA-12.md) | How the pair deals with a zone mismatch (Q-HA-11) | Not refused at apply: a general configuration drift alarm, a forced sync-off switch for stepped migrations and A/B tests, and a clear sync-failure message (options B and C). |
| 2026-11-09 | [Q-HA-13](decision/Q-HA-13.md) | Seal the keys and secrets the HA nodes share to the nodes' own paired WireGuard keys | Option B: a sealed layer (ephemeral X25519, HKDF, AEAD, bound to the paired node keys) on top of the pinned API, carrying the tunnel keys and later the VRRP password and the sync key. |
