# dmzd review: recommendations (2026-11-09)

Read-only review of docs/spec, docs/contracts, docs/decision, docs/dev/design, PLAN, HANDOVER and the Go code at fa5b4c2.
Items marked **[verified]** were re-read in the code by me; others are from reviewer reads with file evidence given.

Each item has an id (S-n, F-n, A-n) so you can accept/reject by id.

---

## Overall

The core pipeline (gateway.yml → typed model → render → plan hash → apply with snapshot and rollback) is sound and well tested. Token handling, TLS pinning,
the sealed key exchange and the SSH forced-command proxy are done properly. The risks cluster in three places:

1. **Two ways to do one thing** (two apply paths; four HA liveness views).
2. **The HA link trusts too much** (lease env sourced as shell, reflectable sync MAC, grindable pairing code, unauthenticated Kea/conntrackd).
3. **Docs drifting from code** (spec says plan/apply/confirm "not built"; references to formula docs that don't exist here).

---

## SECURITY

| Id | Sev | Finding | Fix | Size |
|---|---|---|---|---|
| S-1 | High | **[verified]** Lease env from the peer is executed as root shell. `ha/guard.go:398-407` (PullLease) writes the peer's `env` field verbatim to `/var/lib/dmz/wan-lease.env`; `render/sharedwan_tmpl.go:152` does `. $ENVF` in wan.sh on MASTER. Anyone with the sync key, or a compromised peer guard, gets root on the other node at its next pivot. | Parse LEASE_* in Go (IP, prefix, ints only), write typed `KEY=value` lines; wan.sh reads values without sourcing. Validate the copied dhcpcd lease blob too. | S |
| S-2 | High* | **[verified]** Config-chosen secret paths are sent off-box. `admin.peer.api_token_file` is only checked "absolute" (`validate/admin.go:125`) and `api/sync.go:116` reads it and sends it as a Bearer token to the configured peer URL. An apply-scope caller (Terraform token, MCP with allow_apply, ssh `apply` key) can point it at `/etc/dmz/wg/*/private.key`, the sync key or `pair.key` and an attacker-controlled peer. Same pattern: tunnel broker `url` + `password_file`. Also `GET /v1/keys/tunnels` returns WG private keys to any apply token on an unpaired pair and is not audited. *Severity depends on whether you intend `apply` scope to be less than root (see decision D-1). | Per-kind fixed directories for `*_file`; refuse paths that are other known secrets; make changes to `admin.peer`, overlay peer keys/endpoints, broker URL and `*_file` keys need a higher scope; a peer-only scope for key export, and audit it. | M |
| S-3 | Med | **[verified]** Guard sync MAC can be reflected. `ha/channel.go:51` signs method/path/time/body only; one shared key, no sender/receiver identity, no nonce. An on-path attacker without the key can bounce A's `GET /state` back to A and A accepts its own state as the peer's → split-brain/flap lever. Planned lease renew/grant (ha-lease contract) has the same shape. | Put sender and receiver node ids in the MAC, refuse self-claims, add a random nonce (also fixes two same-second GETs being refused as replays). Fix the contract before the lease is built. | S |
| S-4 | Med | **[verified]** Pairing code is grindable. `Code()` = first 32 bits of SHA-256(sorted pubkeys) mod 10^6, no commitment. An on-path attacker holding the sync key grinds ~2^20 X25519 keys (seconds) so both consoles show the same code. Pin and sealed tunnel keys then go to the attacker. | Commit-then-reveal (send H(pub‖nonce) first, then reveal); code over both keys and both nonces. Like Bluetooth numeric comparison. | S–M |
| S-5 | Med | YAML alias expansion is unbounded (`config/load.go:66` expands `yaml.Node` aliases recursively). A ~1 KB "billion laughs" sent to `/v1/validate`, `/v1/plan`, `sync/plan` or MCP validate makes the root daemon run out of memory. Restart → `RecoverAtBoot` rolls back a pending apply, so plan scope can force a rollback. Bodies over 4 MiB are cut off silently instead of refused. | Refuse aliases/merge keys in gateway.yml (it's a config file) or cap expanded nodes. Return 413 for oversized bodies. Add a fuzz target. | S |
| S-6 | Med | Hold ruleset: `hold_ssh: all` default (R-FW-6) is bare `tcp dport 22 accept` on every interface, without the R-SEC-15 meter. A box whose main ruleset fails stays in hold indefinitely (R-SEC-10) with WAN ssh open. ICMP/ND limits there are global, so a WAN flood can starve LAN ND. | Default `hold_ssh: lan`, or carry the per-source ssh meter and per-source ICMP limits into hold; ND accept only hop-limit 255. Needs a decision (changes a golden). | S |
| S-7 | Med | The SR-008 acceptance is outdated. Kea HA (`:8000`, plain HTTP, no auth) and conntrackd are unauthenticated on the HA link. The acceptance assumed "WireGuard on the HA link — not done", but the `wgha0` overlay now exists. | Move Kea HA URLs and conntrackd onto the overlay (ties into Q-HA-14), or enable Kea basic auth/TLS. Re-open SR-008 as a decision. | M |
| S-8 | Med-low | A LAN client can take DNS names through DHCP hostnames (`leasezones.go:129-199`): `wpad`, `isatap`, `localhost` are allowed, and the last lease wins, so `nas` can be hijacked. | Denylist the WPAD/ISATAP/localhost class; keep a name bound to its MAC until that lease expires. | S |
| S-9 | Low-med | `dmzd.service` (packaging) has only PrivateTmp, ProtectHome, NoNewPrivileges. `dmz-ha-guard.service` has less. Both are root and parse network input. | CapabilityBoundingSet, RestrictAddressFamilies, SystemCallFilter=@system-service, SystemCallArchitectures=native, ProtectClock, ProtectKernelLogs, UMask=0077, ProtectSystem=full + ReadWritePaths. Check with `systemd-analyze security`. | S |
| S-10 | Low | No server timeouts: `api/listen.go:69` has no ReadHeaderTimeout/IdleTimeout/MaxHeaderBytes (slowloris); the guard sync server has no connection cap. | Set timeouts and a connection limit. | S |
| S-11 | Low | Audit gaps: `keys/tunnels`, `keys/sync`, `dns/events`, `dns/forward`, and failed auth outside the audit list are not logged (`api/audit.go:42`). | Audit every authenticated request, plus all authentication failures. | S |
| S-12 | Low | Web UI latent XSS: `ui/index.html` `esc()` doesn't escape quotes and is used in an attribute; CSP allows `unsafe-inline`; the token sits in sessionStorage. | Build the DOM with textContent; use a CSP nonce. | S |
| S-13 | Low | The code doesn't do what R-SEC-16 says. Only `ctl/ipv6` uses O_NOFOLLOW + fstat; `apply/secrets.go` does Stat then ReadFile (follows symlinks, races between check and read); the peer token has no mode check at all. Diagnostics files are never cleaned up. Some subprocess calls are shell strings (`apply/component.go:333-413`), against R-SEC-28 (inputs are validated, so the risk is low). | One `secretfiles.Read` used everywhere; argv-only subprocesses; a retention limit for diagnostics. | S |
| S-14 | Low | Supply chain: CI actions are pinned by tag, not SHA; `archlinux:latest` + `-Syu`; PR CI and release jobs share the `docker` runner label; packages are not signed yet. | Pin by SHA, a dated base image, separate (ephemeral) release runners, package signing (FORGEJO-SETUP §8). | S–M |

Found sound: API tokens (256-bit, hashed, compared in constant time), TLS 1.3 only, wildcard listen refused, unix socket 0600, SSH proxy path/header handling,
scope checks resist path tricks, leaf-cert pinning in every client, sealed exchange (no downgrade), link-local frame HMAC + boot/seq, Lua quoting, atomic rendered-file writes, MCP never returns secrets.

---

## FEATURES

**P1**

| Id | Feature | Why | Hooks | Size |
|---|---|---|---|---|
| F-1 | **SQM/CAKE on the WAN** (`wan.shaping: {down, up, overhead}`; networkd `[CAKE]` for egress, IFB for ingress) | Bufferbloat is the biggest quality problem at a home/SMB edge; OPNsense, OpenWrt and VyOS all ship it; dmzd's spec doesn't mention it. | New R-QOS; R-NET; must move with the WAN pivot under shared-WAN. | S–M |
| F-2 | **Shared-WAN lease + witness** (R-SW-23..33) | Without it the headline shared-HA mode has no fencing against both nodes using the ISP address. All of it is planned, nothing is built, and nothing in PLAN schedules it. | Q-LEASE-1..7, ha-lease contract. **Fix S-3 in the contract first.** | L |
| F-3 | **Flap damping** | Your own Q-HA-16; build it in the single HA authority (A-2), not per view. | Q-HA-16 (option A) | M |
| F-4 | **Config history + backup/restore**: each confirmed apply stores gateway.yml + plan hash; `dmzctl history / diff N / restore N` (through plan/apply); `dmzctl backup` sealed with the Q-HA-13 machinery | OPNsense's best-loved safety feature; the snapshot machinery already exists. | Q-APPLY-2 | S–M |
| F-5 | **`dmzctl test`**: data-path self-test after an apply (DNS resolves, default route works, VIPs on the master, WAN reachable, DHCP answers) | Gives the rollback timer something real to confirm on; doubles as the MCP `test` tool. | not-built Tooling, Q-AI-1 | S–M |
| F-6 | **Kea DHCPv6 + RA M/O flags** | Closes the IPv6 LAN gap that users file most against pfSense/OPNsense. PD on a shared WAN later (M–L). | Q-FEAT-3, R-V6, Q-DHCP-1 pattern for ids | M |

**P2**

| Id | Feature | Hooks | Size |
|---|---|---|---|
| F-7 | Multi-WAN **failover** first (list `wan:`, health probes, per-WAN SNAT, fwmark reply routing); single-node only at first, refused with HA | Q-CORE-7, Q-FEAT-1, routing-nat-v2 | L |
| F-8 | nftables **named sets from feeds** (blocklists, GeoIP, aliases): `firewall.sets`, interval sets, last-good copy kept on fetch failure | PLAN wishes, Q-MIG-2 | M |
| F-9 | DNS: **DoT upstream** (S), **blocklists** via dnsdist (M) | R-DNS | S+M |
| F-10 | **Coordinated HA apply**: backup first, confirm, then master (`/v1/sync/*` already exists; needs A-1) | Q-APPLY-4 | M |
| F-11 | **Upgrade flow** `dmzctl upgrade`: pacman under a rollback timer, one node at a time, backup in maintenance (needs A-3) | Q-HA-15 pattern | M |
| F-12 | Observability gaps: DHCP pool use, dnsdist/Knot stats, guard status, per-zone-pair counters; make the alert catalogue complete (see A-6) | OBSERVABILITY | S–M each |

**P3:** IPv6 WireGuard peers (M); multi-LAN HA (L); VLAN-aware bridge + bridge filtering (M); time-based rules and a guest-zone preset (S each); ACME for the API, DDNS for a DHCP WAN (S–M); a study of flowtable with HA (it's refused today and no decision record covers that).

**Deliberately do not build:** UPnP/NAT-PMP (any LAN host opening WAN holes contradicts plan/apply; offer a pinhole API instead); inline IDS/IPS (at most an nfqueue/mirror hook); a captive portal; an authoritative DNS server / RFC 2136; other distros before 2.0; your own keepalived replacement or IPsec before the lease ships; load-balanced multi-WAN before failover.

---

## DESIGN / ARCHITECTURE

| Id | Impact | Finding | Recommendation | Cost |
|---|---|---|---|---|
| A-1 | High | **[verified]** **Two apply paths, and the daemon's apply is not serialised.** `cli/core.go:69` (`dmzctl apply`, `edit`, `host`, `vpn key`) runs the engine in-process with no timer, snapshot or lock, and ignores a pending API apply, so a later rollback overwrites the CLI's change. `Manager.Apply` (`apply/manager.go:154-178`) unlocks between the "pending == nil" check and setting pending, so two concurrent `/v1/apply` calls (e.g. an operator apply plus a peer `SyncApply`) both run. `snapshot.json`/`pending.json` are plain `WriteFile` (no rename/fsync), so a power loss leaves a corrupt snapshot and no rollback, which is the exact case the timer exists for. | One exclusive lock (flock `/run/dmz/apply.lock`) held across the whole apply by both engine and Manager; the CLI goes through the socket when `dmzd serve` runs (in-process only for `--root`/bootstrap). That makes R-APPLY-49 true. State written temp + fsync + rename. | 2–3 d + rig |
| A-2 | High | **HA authority is spread out.** keepalived + notify shell, the guard (shared-WAN only), Kea HA's own partner-down, conntrackd, and seven tmpfs flag files (`ha.state/maint/hold/guard/garp/pivot/ack`) written by shell, guard and apply. That is four liveness views, so Q-HA-14 and Q-HA-16 would each have to be solved per view per mode. | Make the guard the single HA authority in **both** modes: one state machine, one verdict. keepalived (track_file), Kea (maintenance/partner-down commands), conntrackd and BIRD follow it; flap damping sits at its inputs; a socket API replaces the flag files. Keep the guard a separate small process (it should survive a dmzd upgrade or crash), and **record that as a reversal of Q-CORE-4's "dmzd absorbs the guard."** This is also the path to future-dmzd-keepalive. | 2–3 wk |
| A-3 | Med-high | **No version-skew policy for a pair.** peer-sync says only "add sections on both nodes together". The plan hash includes the dmzd version, so the drift alarm fires during any rolling upgrade. | A pair protocol version and an N/N-1 rule in the contract; exchange it in hello/pair-facts; refuse sync outside the window; hold back the drift alarm during skew; a rig phase with the pair at N and N-1. | ~3 d |
| A-4 | Med | **Rendered configs are syntax-checked only at apply or on the rig.** CI doesn't run `nft -c`, `kea-dhcp4 -t`, `keepalived -t`, `bird -p`, etc. on the goldens; there are no `Fuzz*` tests; ~20 of the last 150 commits are rig settle/timing fixes. | (a) A CI job in the Arch container running each file's existing Validate command over every golden (~1 d). (b) Go fuzz targets for config.Parse → Resolve → Render (invariant: accepted ⇒ renders files that validate) (2–3 d). (c) A netns tier that loads the ruleset and probes packets, moving firewall checks off the rig (~1 wk). (d) One "converged" readiness endpoint that rig checks wait on, ending the settle-fix churn. | see text |
| A-5 | Med | **Three representations of the schema**: gateway.schema.json (the standard per Q-CFG-6, but only used in tests), the hand-written `internal/validate` (5.4k lines, walks an untyped tree), and `model`. `v2()` branches are spread over 4 files. | Also run all golden_errors cases through the JSON schema and assert agreement; a fuzz differential; a single v1→v2 normalising step before validation so the validator sees one schema. | ~1 wk |
| A-6 | Med-low | **Docs drift from code.** R-APPLY-49..53 say "not built" but are built and cited by tests; not-built.md repeats that. Requirement ids R-RT/R-RTG/R-AI/R-MIG are defined only in docs/dev/design (routes, OSPF, MCP, migrator, API, overlay and alerts have no spec file), against CLAUDE.md's "every area in docs/spec". Docs cite `docs/SECURITY-REVIEW.md`, `TODO.md`, `BARE_METAL.md`, `ci-dispatch.md`, `TEST-RESULTS.md`, which don't exist here; PLATFORM-SPEC is cited in 22 files. ALERT-CATALOGUE defers to the formula and lists ~8 of ~19 ids in use. `Q-DNS-5` is used for two different decisions (the 2026-10-27 record is lost). HANDOVER-2026-11-09 is stale in 5 places (version, push budget, the Haiku-watcher rule, `dmz-witness` name, "areas still in formula spec"). | specgate: fail when non-test code cites a "not built" id, and when a "built" id has no test citation; fail on links to missing docs. Spec files for API, overlay, alerts, routing, MCP. ALERT-CATALOGUE becomes dmzd's own. Renumber the lost Q-DNS-5. Fold HANDOVER into CLAUDE.md/AGENTS.md or delete it. | ~1–2 d |
| A-7 | Low | Package hygiene: `internal/dnsnames` (daemon) imports `internal/ctl/dhcp` (CLI), so move the lease parsing to `internal/kea`/`leasezones`; `internal/paths` reads `DMZ_ROOT` from the environment (caused CI run 154 test interference), so pass the root as a value; stub packages `lease`, `witness`, `vpn` and a "not implemented" `dmzd-witness` binary in the package (delete them or mark them); hold the formula byte-compat shims (`pyyaml` emitter, `pyjson`, `pyval`, Ansible recap line) to no new users, with a decision on when goldens may drop PyYAML quoting. | mechanical | ~2–3 d |

Sound, leave it alone: plan hash construction; atomic rendered-file writes with per-file validate; reboot recovery; the primary pushing to the peer through the peer's own confirm protocol (a good basis for F-10 once A-1 exists); `ha/seal` on the standard library only; dnsnames kept out of the apply path.

---

## Decisions this would raise (if you accept the items)

- **D-1** Is `apply` scope meant to be less than root? (Sets the severity of S-2; if yes, a separate `admin` scope for keys, peers and secret paths.)
- **D-2** Hold-ruleset default `hold_ssh` (S-6): `lan`, or `all` with meters.
- **D-3** Re-open SR-008: Kea HA/conntrackd on the overlay or with auth (S-7; ties into Q-HA-14).
- **D-4** Guard as the single HA authority, a separate process; reverses part of Q-CORE-4 (A-2; F-3/Q-HA-16 and Q-HA-14 are then answered inside it).
- **D-5** Pair version-skew window N/N-1 (A-3).
- **D-6** gateway.yml refuses YAML aliases/anchors (S-5).

## Suggested order

1. S-1, S-3, S-5, A-1 (small, high value, no golden changes)
2. A-4a (golden syntax checks in CI), A-6 (specgate + doc cleanup)
3. S-2/D-1, S-4, S-6/D-2, S-9, S-10, S-11
4. A-3, then A-2 with F-3 and Q-HA-14 inside it, then F-2 (lease/witness on the fixed contract)
5. F-1 (CAKE), F-4 (history), F-5 (self-test) as the next user-visible features
