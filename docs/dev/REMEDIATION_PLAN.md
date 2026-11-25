# Remediation plan (review of 2026-11-09)

The triage of [review/RECOMMENDATIONS-2026-11-09.md](../old-docs/review/RECOMMENDATIONS-2026-11-09.md) into work: what is fixed now, what needs an owner decision first,
what is scheduled as a feature, and what is not done. Item ids (S-n security, F-n features, A-n design) are the review's. This plan does not override
[PLAN.md](PLAN.md); accepted items move into PLAN.md as tasks when they start.

## How an item is worked

Every fix follows the rules in CLAUDE.md:

1. A defect gets a bug report first (`bug_reports/report-NN.md`, next free is **report-04**).
2. Behaviour that changes needs a requirement: add or amend the `R-<AREA>-n` in `docs/spec/` in the same commit as the code. Cite the id in code and test names.
3. If the spec is silent or the fix changes golden output, raise a decision record (`docs/decision/<id>.md` + the Open row in OPEN-QUESTIONS.md, committed alone as
   `docs: raise <id>`). A golden change gets a row in DEVIATIONS.md with the decision id.
4. `make check` passes before each commit. A significant fix bumps the patch version in the same commit; a phase that adds a feature bumps the minor.
5. A fix that a unit test cannot prove (HA link, pivots, boot) names the rig block that proves it, and that block runs before the item is marked done.

The decision ids below are raised (records in docs/decision/, rows in OPEN-QUESTIONS.md).

## Triage summary

| Bucket | Items |
|---|---|
| **Phase 0: fix now** (no decision, no golden change) | S-1, S-3, S-5 (size cap and 413 only), S-10, S-11, S-13, A-1, A-6 |
| **Phase 1: harden and test** (no decision) | S-9, S-12, S-14, A-4a, A-4b, A-7 |
| **Decided** (2026-11-10) | Q-SEC-2 = A → S-2; Q-FW-11 = C → S-6; Q-HA-18 = A → A-2, F-3; Q-HA-19 = A → A-3; Q-CFG-7 = A → S-5 (aliases); Q-HA-20 = A → S-4; Q-DNS-8 = A → S-8; Q-HA-17 = A, the overlay in every HA pair → S-7 |
| **Decide first** (owner) | nothing open: Q-HA-14 (Kea (a); `overlay: false` removed) and Q-HA-16 (damping A with B, cap, per-class defaults, role-change rate limit) are decided, 2026-11-12 |
| **Phase 2: HA correctness** (decided; Q-HA-14 still open) | A-3, A-2 with F-3 and Q-HA-14, S-7, then F-2 |
| **Phase 3: features** | F-1, F-4, F-5, F-6, then P2 (F-7 to F-12) |
| **Phase 4: structure** | A-4c, A-4d, A-5 |
| **Not done** | see [Not doing](#not-doing) |

---

## Phase 0: fix now

Small, high value, nothing user-visible changes in the goldens. Order is by risk.

### S-1: lease env from the peer is sourced as root shell (High)

- **Bug report:** report-04.
- **Where:** `internal/ha/guard.go` PullLease writes the peer's `env` verbatim to `paths.HALeaseEnv`; `internal/render/sharedwan_tmpl.go` wan.sh does `. $ENVF`.
- **Fix:**
  1. In Go, parse the peer's `env` into a typed struct (`LEASE_IP` an IPv4 address, `LEASE_PREFIX` 0..32, `LEASE_ROUTER` an IPv4 address, `LEASE_TIME` and
     `LEASE_OBTAINED` non-negative int64). Any other key, a duplicate or an unparsable value: refuse the whole lease and log it (no partial write).
  2. Write the file from the struct, one `KEY=value` per line, so its content is fixed by the code, not the peer.
  3. wan.sh stops sourcing: it reads each key with `sed -n 's/^LEASE_IP=//p'` and checks the shape again (`case` patterns) before use.
  4. Validate the copied dhcpcd lease blob (size cap, and that it is a lease file dhcpcd accepts) before it is written.
- **Spec:** amend the lease-copy requirement in shared-wan.md (and the ha-guard contract's `/lease` message) to say the env is a typed record, never executed.
- **Tests:** table test of the parser with injection cases (`$(...)`, backticks, `;`, a newline in a value, extra keys); a golden diff for wan.sh. The template
  change is a golden change, but it is a security fix with no change to behaviour: put a DEVIATIONS row citing report-04, no decision needed.
- **Rig:** the shared-WAN pivot block (W suite) must pass with a copied lease.

### S-3: the guard sync MAC can be reflected (Medium)

- **Bug report:** report-05.
- **Where:** `internal/ha/channel.go` `SignRequest`/`SignResponse`; the ha-guard contract.
- **Fix:**
  1. The signed string gains the sender node id, the receiver node id and a 128-bit random nonce:
     `HMAC(key, method \n path \n time \n nonce \n from \n to \n sha256(body))`.
  2. A receiver refuses a request whose `from` is itself or whose `to` is not itself; the replay cache keys on the nonce, so two GETs in one second no longer collide.
  3. The response MAC covers the request's nonce and the responder's id.
  4. Version the header (`X-DMZ-Sync: 2`). Accept v1 only during a pair upgrade window (see A-3); until A-3 exists, the two nodes upgrade together, as today.
- **Spec:** the ha-guard contract's authentication section; the planned ha-lease contract gets the same scheme **before** F-2 is built.
- **Tests:** a reflection test (A's own request replayed to A is refused); a self-claim test; a nonce-replay test; the existing round-trip tests updated.

### S-5 (part): oversized bodies are cut silently

- **Where:** `internal/api/server.go` (4 MiB limit).
- **Fix:** refuse an oversized body with 413 and a message naming the limit; never plan a truncated document. Add a node budget to `config/load.go`'s alias
  expansion now (for example 100 000 nodes; an error past it) as a safety cap whatever D-6 decides.
- **Tests:** a body over the limit gets 413; a billion-laughs document is refused under the budget, within a memory bound (`testing.AllocsPerRun` or a size assertion).

### S-10: no server timeouts or connection limits

- **Fix:** `ReadHeaderTimeout`, `ReadTimeout`, `IdleTimeout`, `MaxHeaderBytes` on the API's network server and unix-socket server; a connection cap
  (`netutil.LimitListener`-style, standard library only) on the guard sync server.
- **Spec:** one line in the API/overlay area (or security.md) naming the limits.

### S-11: audit gaps

- **Fix:** audit every authenticated request in one place (`internal/api/audit.go` middleware), not a route list; audit every authentication failure with the
  source and the route. Key-export routes (`keys/tunnels`, `keys/sync`) are logged at a level the alert engine can match.
- **Tests:** a table over every route registered on the mux asserts that each one is audited, so a new route cannot slip through.

### S-13: secret files are not read as R-SEC-16 says

- **Fix:** one `internal/secretfiles.Read(path, Policy)` doing `O_NOFOLLOW`, `fstat` on the descriptor, owner and mode checks, non-empty first line. Replace
  the Stat-then-ReadFile in `internal/apply/secrets.go`, the peer token read in `internal/api/sync.go` and every other secret read (grep for `ReadFile` of
  `*_file` keys). Diagnostics files: keep the newest N (for example 10). Subprocesses in `apply/component.go` and `apply/manager.go` that build a shell string
  become argv lists.
- **Tests:** a symlink to a secret is refused; mode 0644 is refused; a test that walks the code for `exec.Command("sh", "-c"` outside an allow-list.

### A-1: two apply paths, unserialised apply, non-durable state (High)

- **Bug report:** report-06 (the race and the durability); the CLI bypass is the R-APPLY-49 gap.
- **Fix, in three commits:**
  1. **Lock.** `Manager.Apply` holds its mutex, or an "applying" state, from the pending check to the end of the engine run; a second call gets
     `PendingError` (or a new `BusyError`). The engine takes an exclusive `flock` on `/run/dmz/apply.lock` for its whole run, so the in-process CLI and the
     daemon exclude each other too.
  2. **Durable state.** `snapshot.json` and `pending.json` are written temp file + fsync + rename + fsync of the directory. `RecoverAtBoot` with a corrupt
     snapshot raises an alert and refuses to start the API's apply routes until an operator clears it, instead of crash-looping.
  3. **One path.** `dmzctl apply`, `edit`, `host`, `vpn key` go through the socket (`/v1/plan`, `/v1/apply`, `/v1/confirm`) when `dmzd serve` is running; the
     in-process engine stays only for `--root`, bootstrap, and a box with no daemon (it still takes the flock). The CLI prints the rollback deadline and
     `dmzctl confirm` confirms.
- **Spec:** R-APPLY-49 becomes built; a new requirement for the lock and for durable state.
- **Tests:** two concurrent `Apply` calls, exactly one succeeds (with `-race`); a CLI apply while one is pending is refused; a truncated snapshot file at boot
  gives the alert, not a panic.
- **Rig:** the apply/confirm/rollback block; a power-cut test is out of scope for the rig (unit test with a fault-injecting FS).

### A-6: docs drift

One commit per bullet, docs only:

1. R-APPLY-49..53: set the status (built, citing the tests that exist) once A-1's third commit lands; R-APPLY-50..53 now. Fix not-built.md's first table and the
   dmz-leased line (built, Q-DNS-5).
2. **Q-DNS-5 collision:** the 2026-10-27 "roll both back" decision gets a new id (next free Q-DNS-n), a record rebuilt from the OPEN-QUESTIONS row, and the row
   renumbered. Grep for citations of Q-DNS-5 and point each at the right one.
3. Spec files for the areas defined only in docs/dev/design: API and peer sync (R-API), overlay (R-OVL), alerts (R-ALERT), routing (R-RT, R-RTG), MCP (R-AI),
   migrator (R-MIG). Move the requirement paragraphs; designs keep the reasoning and link back. Add them to the migrated-areas table and to specgate.
4. Remove or rewrite every citation of a document that does not exist here (`SECURITY-REVIEW.md`, `TODO.md`, `BARE_METAL.md`, `ci-dispatch.md`,
   `TEST-RESULTS.md`, PLATFORM-SPEC, PLATFORM-ALERTING, SPEC 9.x outside golden content). Where the old text carried a fact, state it in place.
5. ALERT-CATALOGUE.md becomes the catalogue of record, with every AL-* id the code raises (generated list checked by a test).
6. HANDOVER-2026-11-09.md: fold what is still true into CLAUDE.md and AGENTS.md (in step, same commit), delete the rest.
7. bug_reports/README.md still describes the formula-first process; rewrite it for dmzd alone.
8. **specgate** gains three checks: a "not built" or "planned" id cited by non-test Go code fails; a "built" id with no test citation and no rig evidence fails
   (start as a warning, become failing once the backlog is clear); a markdown link to a missing file in docs/ fails.

---

## Phase 1: harden and test (no decision needed)

| Item | Work | Done when |
|---|---|---|
| S-9 | Sandbox `dmzd.service` and the rendered `dmz-ha-guard.service`: `CapabilityBoundingSet` (the set each needs, found by trial on the rig), `AmbientCapabilities` none, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `ProtectClock`, `ProtectKernelLogs`, `ProtectKernelModules`, `UMask=0077`, `ProtectSystem=full` with `ReadWritePaths=` for what each writes. Requirement in security.md beside R-SEC-25. | `systemd-analyze security` scores recorded in the requirement; rig full run passes. Guard unit text is a golden change (DEVIATIONS row, security fix). |
| S-12 | Web UI: build the DOM with `textContent`/`setAttribute`, no `innerHTML` with data; CSP with a per-response nonce, drop `'unsafe-inline'`. | A test that greps `ui/` for `innerHTML` and `unsafe-inline`. |
| S-14 | CI: pin every action by commit SHA; a dated `archlinux` base image (or the repo's own image) instead of `latest` + `-Syu`; release jobs on their own runner label, ephemeral; package signing per FORGEJO-SETUP §8. `genwf.py --check` enforces the SHA pins. | The workflows pass `genwf.py --check` with the new rules. |
| A-4a | A CI job in the Arch container runs each rendered file's existing `Validate` command (`nft -c -f`, `kea-dhcp4 -t`, `keepalived -t -f`, `bird -p -c`, `dnsdist --check-config`, `kresd`/knot check, `systemd-analyze verify` for units) over every golden example. | Job green on all 18 examples; a deliberately broken golden fails it. |
| A-4b | Go fuzz targets: `config.Parse`, `model.Resolve`, `render.Render` chained (no panic; a document validate accepts renders), `pyyaml.Dump`, the enrolment blob decoder, the lease env parser (S-1), the sync frame parser (S-3). Seed corpora from examples and golden_errors. Run 1 minute each in CI, longer in a nightly. | Targets exist and run in CI; crashers found are bug reports. |
| A-7 | Move Kea lease parsing out of `internal/ctl/dhcp` into `internal/kea` (dnsnames stops importing a CLI package); `internal/paths` takes the root as a value, no `os.Getenv("DMZ_ROOT")`; delete the stub packages `internal/lease`, `internal/witness`, `internal/vpn` and stop packaging the "not implemented" `dmzd-witness` until F-2 (or keep the binary and say so in not-built.md); a comment in each formula byte-compat shim (`pyyaml`, `ha/pyjson.go`, `validate/pyval.go`, the Ansible recap line) that bars new users. | `go list` shows no `internal/ctl/...` import from a daemon package (a test asserts it). |

---

## Decisions to raise

Raised 2026-11-09 (records written, not yet committed; commit them alone as `docs: raise <ids>`). Recommended option first.

| Id | Question | Options (recommended first) | Unblocks |
|---|---|---|---|
| Q-SEC-2 (D-1) | Is the `apply` scope meant to be less than root? | **A** yes: add an `admin` scope; changes to `admin.peer`, overlay peer keys and endpoints, the broker URL and any `*_file` key need it; key export gets a peer-only scope. **B** no: document that apply = root, and fix only the file-path confinement. | S-2 |
| Q-FW-11 (D-2) | Default of `hold_ssh` | **A** `lan` by default; **B** keep `all`, but the hold carries the per-source ssh meter and per-source ICMP/ND limits; **C** both. Recommended C. | S-6 |
| Q-HA-17 (D-3) | Re-open SR-008: authenticate Kea HA and conntrackd | **A** move both onto the `wgha0` overlay (with Q-HA-14's failure answer); **B** Kea basic auth/TLS on the HA link, conntrackd stays; **C** keep the acceptance. | S-7 |
| Q-HA-18 (D-4) | One HA authority | **A** the guard becomes the single HA authority in both modes, a separate small process; keepalived, Kea, conntrackd and BIRD follow its verdict; it replaces the flag files with a socket API. Partly reverses Q-CORE-4 ("dmzd absorbs the guard"). **B** keep today's split and build Q-HA-14/16 per component. | A-2, F-3, Q-HA-14, Q-HA-16 |
| Q-HA-19 (D-5) | Version skew in a pair | **A** a pair protocol version, N/N-1 allowed, sync refused outside it, the drift alarm held back while versions differ, and an upgrade order of backup first, in maintenance; **B** both nodes must run the same version (refuse sync otherwise). | A-3, F-11 |
| Q-CFG-7 (D-6) | YAML anchors and aliases in gateway.yml | **A** refused (a config error naming the line); **B** allowed under a node budget. Golden_errors case either way. | S-5 |
| Q-HA-20 (D-7) | Pairing code protocol | **A** commit-then-reveal with nonces, the code over both keys and nonces (old nodes cannot pair with new ones; pairing is rare); **B** a longer code (8 or 9 digits) over the same hash; **C** keep it and document that the code adds little beyond the sync key. | S-4 |
| Q-DNS-8 (D-8) | Lease names a LAN client may claim | **A** denylist (`wpad`, `isatap`, `localhost`, and names in `dns.overrides`) plus a name bound to its MAC until that lease expires; **B** denylist only. | S-8 |

Q-HA-14 and Q-HA-16 are decided (2026-11-12); with Q-HA-18 decided A (2026-11-10), their answers are built inside the guard.

## Items blocked on a decision

| Item | After | Work in outline |
|---|---|---|
| S-2 | Q-SEC-2 = **A** (decided 2026-11-10) | Confine every `*_file` key to a per-kind directory (`/etc/dmz/peer/`, `/etc/dmz/ha/`, ...); refuse a path that is another known secret; an `admin` scope above `apply` through the API, ssh keys, MCP and Terraform, required by any plan that touches `admin.peer`, overlay peer keys and endpoints, the broker URL or a `*_file` key; `keys/tunnels` behind the peer-only scope, audited. Error goldens for the refused paths. |
| S-6 | Q-FW-11 = **C** (decided 2026-11-10) | Hold ruleset golden change (all examples), DEVIATIONS row; rig boot block. |
| S-5 (aliases) | Q-CFG-7 = **A** (decided 2026-11-10) | Loader change and an error golden. |
| S-4 | Q-HA-20 = **A** (decided 2026-11-10) | Pairing protocol version bump; contract change; rig N block (pairing). |
| S-8 | Q-DNS-8 = **A** (decided 2026-11-10) | leasezones change; DNSN requirement; unit tests with a hostile hostname. |

---

## Phase 2: HA correctness

Order matters: the skew policy first (every later HA change is a rolling upgrade), then the single authority, then the lease on top of it.

1. **A-3** (Q-HA-19 = A): pair protocol version in hello and pair-facts; the peer-sync contract states the window; the drift alarm (AL-HA-15) is held back
   while versions differ; a rig phase with the pair at N and N-1. Write the upgrade procedure in HA-SETUP.md. ~3 days.
2. **A-2 + F-3 + Q-HA-14** (Q-HA-18 = A): the guard's state machine runs in VIP mode too; inputs are per path with damping (Q-HA-16 option A) at the
   inputs; outputs drive keepalived (`track_file`/priority), Kea (`ha-maintenance-start`, partner-down), conntrackd and BIRD; the seven flag files become one state
   published by the guard plus a socket API; dnsnames reads the socket. Contracts ha-state and ha-guard rewritten. Built behind a mode switch, rig both modes,
   then the old path removed. ~2–3 weeks.
3. **S-7** (Q-HA-17 = A, the overlay in every HA pair): classic VIP pairs gain pairing (R-SW-38) and the overlay (R-SW-39), with the peer's HA address as the
   WireGuard endpoint. Kea HA URLs and conntrackd move to the inner addresses in every pair, and the native tcp 8000 and udp 3780 rules on the HA link are
   removed. An upgrade step pairs existing classic pairs (minor version bump; the mixed-version rule of Q-HA-19 applies). Failure handling per Q-HA-14
   (guard-gated Kea takeover under Q-HA-18). Rig: cut only the overlay port, then fail over inside the cut.
4. **F-2** shared-WAN lease and witness (R-SW-23..33): on the S-3 authentication scheme and inside the single authority. The injected-clock tests (R-SW-32) are
   written first. `dmzd-witness` returns to the package here. L.

---

## Phase 3: features

Each needs a requirement and, where the spec is silent, a decision record before it is built (PLAN.md "Feature wishes" rule).

| Order | Item | First step |
|---|---|---|
| 1 | F-1 CAKE on the WAN (decided: Q-NET-5; `shaping measure`/`setup` = F-15 and autorate = F-14 are future improvements) | Was: Raise Q-NET-4: keys (`wan.shaping.down/up/overhead`), ingress via IFB, behaviour with a shared WAN pivot. |
| 2 | F-4 config history, backup/restore | Raise Q-APPLY-10: retention, what a backup contains (secrets sealed or excluded), restore always through plan/apply. Builds on A-1. |
| 3 | F-5 `dmzctl test` | Requirement in cli.md: the checks, their output, exit codes; the MCP `test` tool shares them (Q-AI-1). Can gate an automatic confirm later. **Built** (R-CLI-44 to R-CLI-46, `internal/ctl/selftest`); the MCP tool is R-CLI-47, planned. |
| 4 | F-6 Kea DHCPv6 and the RA M/O flags | Raise Q-V6-4: stateful vs stateless per zone, stable v6 subnet ids (Q-DHCP-1 pattern), HA hot standby for dhcp6. |
| 5 | F-10 coordinated HA apply | After A-1 and A-3: backup first, confirm, then the master; Q-APPLY-4 revisited. |
| 6 | F-11 upgrade flow | After A-3: `dmzctl upgrade` under a rollback timer, one node at a time. |
| 7 | F-12 observability gaps, F-9 DoT upstream and DNS blocklists, F-8 named sets from feeds | Each its own decision. |
| 8 | F-7 multi-WAN failover | Q-CORE-7 revisited; single node only first; refused with HA. |
| 9 | F-13 large MTUs (jumbo frames) | Owner, 2026-11-13: "The infra does selectively support 9100 bytes, but this is not the real world. Add a future improvement for dealing with large MTUs." The rig runs at 1500 max (a 9100 MTU on the rig NICs hid a path-MTU blackhole: a ~1559-byte TLS ClientHello between hostc and cli2 hung). Work: a per-link `mtu` key, MSS clamping and PMTUD behaviour for forwarded traffic and for dmzd's own listeners when LAN, WAN and tunnel MTUs differ (WireGuard, 6in4 1480, VLAN overhead, PPPoE), HA link and overlay MTUs, a doctor check that flags an MTU mismatch between a zone and its clients (Q-NET-4: IPv4 and IPv6 probes, default targets 8.8.8.8, 1.1.1.1 and the two IPv6 resolvers; over a 6in4/HE tunnel the IPv6 probe verifies the tunnel config), and a rig phase with a 9000-byte LAN. Needs a decision record (Q-NET-n) first. |
| 10 | F-15 `dmzctl shaping measure` and `shaping setup` | Future improvement (Q-NET-5, owner 2026-11-13). `measure`: on demand, never on a timer; a short bulk download and upload against a target the admin names (`shaping.measure_target`: an iperf3 server or an HTTP file; no built-in target) with a latency ping to the same host, reports sustained throughput and the latency rise, prints the `wan.shaping` snippet at a headroom percentage; runs with shaping off. `setup` walks `measure`, shows the snippet and the effect and writes nothing (applying is a config edit through plan/apply). Needs the requirement in cli.md and the doctor's bufferbloat finding ("shaping would help") and the overhead hint from the MTU sweep (Q-NET-4), which belong to the doctor work. |
| 11 | F-14 continuous autorate for shaping | Future improvement (Q-NET-5). For links whose speed changes (LTE, Starlink, DOCSIS evenings): adjust `down` and `up` from the RTT to reflectors while loaded, in the manner of cake-autorate. A long-running controller with its own failure modes; its own decision record first. |

F-1 status: the keys, validation, renderer, HA active-node rule, apply handler and `dmzctl shaping status` are built (R-CFG-50, R-VAL-440, R-NET-12, R-HA-40, R-APPLY-60, R-CLI-50); the schema 2 keys are in `internal/config/schema_v2.json`; unit tests and test data (`internal/render/testdata/shaping-*`); no reference golden changes. Left: rig proof (block SHP, `tests/rig/SHAPING-BLOCK.md`, written, not run), the doctor's bufferbloat finding and overhead hint (doctor work), `reference/gateway.schema.json` (the owner's; v1) does not know the keys.

P3 items (IPv6 WireGuard peers, multi-LAN HA, VLAN-aware bridge, time-based rules and a guest preset, ACME and DDNS, flowtable with HA) stay in PLAN.md's
"Feature wishes" until the owner picks them.

## Phase 4: structure

| Item | Work |
|---|---|
| A-4c | A netns integration tier: a privileged CI container loads the rendered ruleset into namespaces wired as WAN/LAN/guest and probes it (allowed, refused, NAT), so firewall behaviour is checked without the rig. Start with the standalone example. |
| A-4d | One readiness endpoint (`/v1/status/converged`: applied, units reloaded, HA settled) that rig checks wait on instead of per-check polling. Rig checks move to it one suite at a time. |
| A-5 | Every golden_errors case also runs through `gateway.schema.json`, and a test asserts the two agree; a fuzz differential (validate accepts ⇒ the schema accepts); a single v1→v2 normalising step before validation, so `internal/validate` handles one schema. |

---

## Not doing

Recorded so they are not raised again without new reasons:

- UPnP / NAT-PMP (a LAN host opening WAN holes contradicts plan/apply; a pinhole API or Terraform covers the need).
- Inline IDS/IPS (at most an nfqueue or mirror hook to an external sensor, if asked).
- A captive portal.
- An authoritative DNS server, RFC 2136.
- Distributions other than Arch before 2.0.
- A keepalived replacement or IPsec before the lease (F-2) ships.
- Load-balanced multi-WAN before failover.

## Tracking

| Item | Bucket | Status |
|---|---|---|
| S-1 | Phase 0 | done in 1.32.1 (36c070c); rig proof: run 197 (rig-sa-suite W L N, build d5f0dba / 1.33.0, 459 PASS 0 FAIL 2 SKIP by design) |
| S-3 | Phase 0 | done in 1.32.5; rig proof: run 197 (the sync channel v2 through every pivot, takeback and restart of phases W and L) |
| S-5 (cap, 413) | Phase 0 | done in 1.32.6 |
| S-5 (aliases) | Q-CFG-7 = A | done in 1.33.2 (R-CFG-48, Go tests; the golden_errors case waits for the owner) |
| S-10 | Phase 0 | done in 1.32.7 |
| S-11 | Phase 0 | done in 1.32.8 |
| S-13 | Phase 0 | done in 1.32.9 (vpnrun, `dmzctl secret` and the host probes are not moved; named in R-SEC-38) |
| A-1 | Phase 0 | done in 1.33.0 (lock, durable state, pending refusal, the CLI through the daemon: Q-APPLY-10 = A); rig proof: run 194 (rollback timer, in-process path, 11 PASS 0 FAIL); a rig block for the daemon-path apply, confirm and rollback is still to write |
| A-6 | Phase 0 | done (bullets 1 to 8); R-API, R-OVL, R-ALERT were written fresh from code and tests, review them |
| S-12 | Phase 1 | done in 1.34.3 (R-API-7: DOM calls only, `app.js` and `style.css` as files, CSP without `'unsafe-inline'`; `TestUI_RAPI7_NoMarkupFromDataAndNoInlineCode`) |
| S-14 | Phase 1 | part done: every action pinned by commit SHA and the Arch image dated (`archlinux:base-20261101.0.620205`), enforced by `PinTests` in `tests/test_ci_workflows.py` (runs in `make check`); left (infrastructure, the owner): release jobs on their own ephemeral runner label, package signing (FORGEJO-SETUP §8). `pacman -Syu` stays, because Arch keeps only current packages |
| S-9 | Phase 1 | part done in 1.34.4: the safe directives on `dmzd.service` and the guard unit (R-SEC-25, golden change logged). Rig proof: run 229-230 block `unit` (AR.*, hosta and hostc: the packaged unit starts under the confinement, applies and undoes an edit, nothing refused, `systemd-analyze security` 7.0 MEDIUM; the first run found a real bug, `ReadOnlyPaths=/efi` on a node without /efi, fixed in 680f33e) and run 231 (rig-sa phases W L, 459 PASS 0 FAIL: the guard runs under its confinement). Left: the capability set, the syscall filter and `ProtectSystem` (dmzd installs packages and moves links, so they need trial one by one), and the score of the guard unit |
| A-7 | Phase 1 | done in 1.34.5: Kea client and lease model in `internal/kea` (`TestLayers_RA7_NoDaemonPackageImportsACommandPackage`); `internal/paths` takes the root as a value (`paths.RP(root, p)`; `DMZ_ROOT` is read in the `cmd/` mains and `cli.Ctx` only); stub `internal/vpn` deleted; "compatibility shim" comments in `pyyaml`, `ha/pyjson.go`, `validate/pyval.go` and the recap line. Kept on purpose: `internal/lease` and `internal/witness` (docs/spec/shared-wan-lease.md and docs/contracts/ha-lease.md cite them until F-2 builds them) and the `dmzd-witness` binary (a stub that exits 2) |
| A-4a | Phase 1 | built: `TestGoldenValidators_RAPPLY25` and the CI job `validators` (green in run 224: 59 files across five validators; nft is skipped in the container and covered by the rig apply; it gates `summary`) |
| A-4b | Phase 1 | done in 1.34.5: `internal/fuzzchain` (`FuzzChain`, `FuzzLeaseEnv`), `pyyaml.FuzzDump` (round trip through the config parser), `enrol.FuzzBlob` (request, response and stored request), `ha.FuzzServe` and `ha.FuzzPeerRaw` (the sync channel server side and the peer answer decoder), `ll.FuzzDecode` (link-local frames); 20 s each locally with no crasher; CI job `fuzz` runs every target 1 minute (`packaging/ci/regress.sh fuzz`, `DMZD_FUZZTIME`). Left: the nightly run (the repository has no schedule trigger) |
| A-8: a golden update path (`make golden-update`: the harness writes `reference/golden/` from the renderer) and the backfill checks of docs/dev/GOLDEN-CHANGES.md | Phase 1, first (CLAUDE.md "Changing the goldens", 2026-11-10) | built (make golden-update; a clean tree stays clean) |
| Q-SEC-2 (A), Q-FW-11 (C), Q-HA-18 (A), Q-HA-19 (A), Q-CFG-7 (A), Q-HA-20 (A), Q-DNS-8 (A) | decided 2026-11-10 | spec changes open (each with its work item) |
| Q-HA-17 (A, the overlay in every pair) | decided 2026-11-10 | S-7 open |
| Q-HA-14 | decided 2026-11-10 (Kea (a)) and 2026-11-12 (`overlay: false` removed, no deprecation) | the removal is part of S-7 and A-2 |
| S-2 | part done in 1.33.1 (the `admin` scope for protected keys, R-SEC-39; the `peer` scope for key export, R-SEC-40; key export audited) | done in 1.33.6: the `*_file` path confinement (R-SEC-41, Q-SEC-3 = A) and `dmzctl secret migrate` run by the package scriptlets; the `reference/` edit was done by the owner (41 files), committed in 295414d; left: a rig block for `dmzctl secret migrate` through a package upgrade, and a note that peer-sync tokens minted at `apply` scope must be recreated as `peer` |
| S-4 | Q-HA-20 = A | done in 1.33.5: commit-then-reveal pairing (protocol 2, `internal/ha/pairing`, `internal/ha/ll`), contract and R-SW-38 rewritten with a verified vector, unit tests; left: rig block L2 on the new build (rig proof pending) |
| S-8 | Q-DNS-8 = A | done in 1.33.4: denylist (`wpad`, `isatap`, `localhost`) and first-holder-keeps (R-DNSN-12, unit tests); the admin-extendable list is `dns.deny_names` (1.34.18, R-DNSN-12 (3), schema entry) |
| S-6 | Q-FW-11 = C | renderer, spec (R-FW-5, R-FW-6), tests, DEVIATIONS row and the 16 regenerated `etc__dmz__nftables.hold` goldens done in 1.33.3; the schema default and the goldens are changed (owner); rig boot block: run 206 (phase E, `c3: broken`) was inconclusive, because the broken scenario boots hostb with no address, so the hold never faced a client; the scenario that keeps the network up and boots a broken ruleset is `c3: brokenrules` (`C3.hold-in-force`, `C3.hold.icmp`, `C3.hold.ssh` from the LAN, and new `C3.hold.ssh-wan`: no ssh from the WAN side with `hold_ssh: lan`): block written, not yet run (needs the stage 4 reboot of hostb; SUITE `phases: E`, `c3: brokenrules`) |
| A-2 / F-3 (part 1) | Q-HA-18 = A, Q-HA-16 | in 1.34.10 (shared-WAN guard only): the guard runs a damper per path (`ha_link`, `peer_lan`, `ll:<iface>`) and the machine reads damped state (R-HA-25 rules 1-4, 6, 7), the role-change limiter with its state file, AL-HA-25 and AL-HA-30 raised and cleared (log, status file, doctor), `dmzctl ha status` raw and damped view, `dmzctl ha rate-reset`; left: the guard as the authority in VIP-HA mode (no guard process there; keepalived, Kea and conntrackd do not follow it), the config keys (schema, validation, render), overlay and WAN inputs, the pivot minimum interval (rule 8), the rig phase |
| A-3 | Q-HA-19 = A | done in 1.34.9 (R-HA-31): pair protocol version (`internal/ha/pairing/skew.go`), `X-DMZ-Pair` header and `pair_protocol`/`dmzd_version` in sync/shared and pair-facts, window enforced by pusher and receiver (409), AL-HA-15 held back while builds differ, AL-HA-16 `version` outside the window, contract, HA-SETUP.md upgrade procedure, unit tests; left: the version in the link-local hello (unsafe for N-1 nodes, see R-HA-30), the window on the key pull and on coordinated apply (F-10), the rig phase at N and N-1; rig proof: block N11 written, not yet run (phase N on the vip pair, `DMZ_PAIR_PROTOCOL` test hook on hostb: a push inside the window goes through with `ha.drift` held back; two versions apart the push is refused with `pair protocol skew`, AL-HA-16 `version` raised, the peer's document unchanged); the rig has no admin overlay, so the block builds one, and it found that the main ruleset does not accept tcp/8443 on `wgadm-lan` (the block inserts that rule by hand; a defect to report) |
| S-7 | Q-HA-17 = A | step 2a done (R-SW-44, Q-HA-22): `ha.link.mode: v4` is refused and every pair is link-local, six HA example goldens regenerated (nftables, sysctl, ha0 network file); left, each blocked on an open decision: Kea and conntrackd on the inner addresses and the native rules removed (Q-HA-27, and the Kea gate wired in a daemon), a VIP pair without `ha.sync_key_file` cannot pair (Q-HA-26), the key `ha.link.mode` (Q-HA-25), the upgrade step for running classic pairs, the rig blocks. Earlier: part done in 1.34.6 (the removal; the pairing question is Q-HA-22): `ha.link.overlay` removed (Q-HA-14, 2026-11-12); the rest is spec R-SW-43 (planned) and waits on A-2 (the Kea gate), a pairing exchange for pairs without a link-local path, and the HA-example golden changes (the examples moved to schema 2 and schema 1 HA is refused in 1.34.11: Q-HA-23, R-HA-32; `gateway-bird-ha` moved to schema 2 in 1.34.15: Q-HA-24, R-HA-22) |
| A-2/F-3, F-2 | Phase 2 | partly built. Part 1 (1.34.11): the shared-WAN guard damps its path inputs and limits role changes (R-HA-25, R-HA-30: `internal/ha/damping.go`, `dmzctl ha status` raw/damped lines, `dmzctl ha rate-reset`, AL-HA-25/30). Part 2 (1.34.10 to 1.34.12): the guard builds and runs its machine for a VIP pair (`ha.sync_key_file` in every schema 2 pair, `dmzctl ha pair` and bootstrap for it) and the Kea takeover gate exists as a library (R-HA-33, not wired: the Kea command is for rig L8); schema 1 HA is refused and five of the six HA examples are schema 2 (R-HA-32, Q-HA-23). Part 3: a VIP pair that names `ha.sync_key_file` renders the guard unit and settings and keepalived tracks the guard's hold file (R-HA-33; no golden changes, the examples name no key); the Kea gate is wired behind `DMZ_KEA_GATE` (opt-in until the rig phase N13 decides the Kea command); the dampers and the limiter run in the VIP guard; `ha.damping` (schema 2: classes, `pivot_min_interval`, `role_limit`); the overlay and WAN classes have inputs and a guarded VIP pair tracks the damped WAN verdict (`ha.wan`); the pivot minimum interval is in `wan.sh` (3 golden files); rig blocks N12 and N13 written, not run. Open: Q-HA-25 (what a tripped limiter stops in a VIP pair), the Kea command (N13), the socket API in place of the flag files (the contract says "not designed here"; no requirement yet), keepalived's own VRRP election still reacts to the raw link, F-2 |
| F-1, F-4, F-5, F-6, F-10, F-11, F-12, F-9, F-8, F-7, F-13 | Phase 3 | open |
| A-4c | Phase 4 | built, gap: `internal/netns` (R-FW-40: `TestNetns_RFW40_StandaloneRuleset`, `TestNetns_RFW40_ZonesRuleset`; veth-wired WAN, LAN, office and guest namespaces, TCP/UDP/ICMP probes, NAT and port forward; runs as root or through `unshare -Urnm`) and the CI job `netns` (privileged Arch container, allowed to fail, not in `summary`). Gap: the assertions skipped where they were written (no nf_tables ct/limit/log/nat modules for the running kernel), so the first verdict is the CI job; then move it into `summary` |
| A-4d | Phase 4 | built, gap: `GET /v1/status/converged` and `dmzctl converged` (R-API-9; `TestConverged_RAPI9_*`); `suitelib.wait_converged` with a fallback, first user suite_m `m_ha`. Left: the other suites move one at a time (each after its own rig run), and the m_ha move is not rig-run yet |
| A-5 | Phase 4 | partly done. Built: every golden_errors case runs through `gateway.schema.json` with a reasoned allowlist of the 35 cases only the validator can refuse (R-CFG-49, `TestGoldenErrorsSchema_RCFG49`); the differential fuzz validate-accepts implies schema-accepts (R-CFG-51, `FuzzValidateImpliesSchema_RCFG51`, picked up by the CI `fuzz` step; 2 minutes locally, no finding); the schema version is decided in one place in the validator (R-VAL-436, `internal/validate/normalize.go`). Open: the rewrite itself. A v1 document is still validated as v1: a v1 document that carries a schema 2 key must keep refusing with `needs schema_version: 2` and v1 HA with the Q-HA-23 text (golden_errors content), so the document cannot simply be lifted to v2 first. The remaining work is to let the validator run one rule set, with the "needs schema_version: 2" refusals and the v1 HA refusal as a pre-pass over the raw document (they are keyed by path and already listed in R-VAL-436's gates), after which the v1 branches in `ha.go`, `nat.go`, `advertise.go` and `cross.go` (all through `isV2` now) can go; `model.Resolve` still reads `schema_version` itself (`resolve.go`, `m.V2`), and `reference/gateway.schema.json` has no schema 2 keys (the owner's file; the v2 fragments are in `internal/config/schema_v2.json`) |

## State of play, 2026-11-11 (saved before a pivot)

Done and committed (versions 1.33.1 to 1.33.6): S-2 (admin scope R-SEC-39, peer scope R-SEC-40, path confinement R-SEC-41 with `dmzctl secret migrate`), S-5 aliases (R-CFG-48),
S-6 (hold: `hold_ssh` default `lan`, per-source meters), S-8 (R-DNSN-12), S-4 (pairing protocol 2). Decisions made this round: Q-SEC-2 A, Q-SEC-3 A, Q-FW-11 C, Q-CFG-7 A, Q-HA-20 A, Q-DNS-8 A.

Rig evidence: Phase 0 proved (runs 194, 197). Run 199/200 and 205/206 read; the N3/N4 DNS checks were changed to the first-holder rule (a926a8b). Soaks of 120 minutes, all green: run 208 (rig-1, vip,
8 failovers) and 209 (rig-sa, shared): reports in `docs/ci/soak/`. Finding: conntrackd RSS grows 5 to 18-26 MB with the synced table and uses 4-5 % of a CPU; the soak sampler reads no dmzd process (the
`dmzd` columns are empty), to fix.

Open, in order of cheapness:
1. S-6 rig proof (scenario change above); S-4 rig proof is in run 199 (L2 pairing passed).
2. A-1 daemon-path apply/confirm/rollback rig block: needs the single-node lane (below) because the suites set `DMZ_APPLY_VARS` and stay in process.
3. Single-node lane: rig-2 coordinated by `clic` (10.77.5.175 on the control network `ens18`, same L2 as hostc's WAN side; `ens19` is on isonet2, VLAN-capable, no test uses it). Owner, 2026-11-13: "hostc: single node; cli2: single node client / tf lan client; clic: external coordinator/wan-side similator"; "clic is the coordinator for hostc".
   The `single` profile (`tests/rig/single/network.json`) has hostc, cli2 and clic (clic is the role `cliw`); `rig-single-suite.yml` (generated by `genwf.py --profile single`, group `rig`, so Forgejo queues it behind any rig-1/rig-2 run) runs phase T (`tests/rig/suite_t.py`: A-1 daemon path, S-2, S-5, S-8, S-10, S-11 and Terraform FROM cli2 against `https://192.168.88.1:8443`; clic probes the WAN side) and phase U (VLAN, below). Left: S-6 boot hold on hostc, S-13 (needs a lane config with a secret file) and the first run.
4. Phase V (VLAN) for vip-ha, shared-ha and the single lane (single lane: **written, not yet run**, phase U in `tests/rig/suite_u.py`, hostc LAN = VLAN 20 on `ens19`, cli2 tagged, DHCP over the VLAN, untagged and wrong-VLAN-id DHCP unanswered; trunk NIC `ens19` on both, owner 2026-11-13): VLANs only to the hidden nodes (cli1, cli2, sa-cli) and their firewalls, nothing tagged to cliw, sa-isp or clic. Needs the trunk NIC names
   of sa-a, sa-b, sa-cli, hostc and cli2 and confirmation that the Proxmox trunk carries VLANs 10 and 20 only; then take the NIC from each profile's network.json instead of `VLAN_NIC` in `rigcfg.py`.
5. Phase 1: S-9, S-12, S-14, A-4a, A-4b, A-7, A-8. Phase 2: A-3, A-2/F-3, S-7, F-2 (Q-HA-14 and Q-HA-16 are decided, 2026-11-12).
6. Stage 7 (performance) re-run after the soaks, both rig groups free.
7. Owner items: the `golden_errors` case for YAML aliases (R-CFG-48); the `dns` config key and schema entry for an admin-extendable name denylist (S-8); drop `overlay` from `reference/gateway.schema.json` (Q-HA-14).
8. Not a product bug (owner, 2026-11-11): the sa-a and sa-isp boots with no kernel modules (`cannot create wan0`, no conntrack table) were a system-update problem (a kernel package
   upgraded under a running or half-updated node), so no bug report. The one soft lockup on sa-a (`napi/s2s-rig2-0`, WireGuard mesh, probably the perf run 191) is unexplained and not pursued. The
   stage-6 correction in docs/old-docs/STATUS-2026-11-10.md is left as it is: nobody has evidence either way.

## Status block, 2026-11-13 evening (build 89bb12a, 1.35.4; details in [summaries/2026-11-13-1940.md](summaries/2026-11-13-1940.md))

Proved on the rig: S-1, S-3, S-4 (L2 pairing, run 199), S-6, S-9, A-1, the Phase 0 items and S-2 (phase T, run 281: 90 pass), plus the VIP guard on a rig pair (N12 passed in run 289, N 227 pass).
Built, unit-tested only: A-4a, A-4b, A-7, S-12, A-3 (N11 not run), A-4c (CI job red, allowed to fail), A-4d (one suite), A-5 (pre-pass open), F-1 shaping (SHP blocks never run), doctor MTU (R-DOC-6 no block), Q-HA-28 inner addresses (R-SW-43 "built, gap").
Not proved: the shared-WAN pivot fix (faeb2da, local), Kea gate hold/release (N13 fails; gate is opt-in, 1.35.4), cross-rig X (run 293 shows `X.HA.soft.rw.outage` 151 s). Not started: F-2, F-4, F-6..F-13.

## Open item: package build and test on other Linux distributions (owner, 2026-11-14)

Owner: "We will have to make package build and testing for other linuxes using docker. There is a docker ci host for forgejo. We won't run the full regression today. Maybe later. Not today."

Scope for later: build the packages (Debian, Ubuntu, Fedora, CentOS; the Arch one is built in CI already) in containers on the Forgejo docker CI host, and test them there; the images need `zig` (or the packaging opt-out for the Zig hook: Debian `DMZD_NO_HOOK=1`, RPM `--without hook`, see docs/dev/DEPS.md and Q-DNS-10); release tarballs (`packaging/ci/build-binaries.sh`) lack the hook. Not today: no distribution regression is run until the owner schedules it.

Done for `dmzd-tools` (owner, 2026-11-25: "we want to at least have dmzd-tools available for the other linuxes"): `testing.yml` builds it as
.deb and .rpm from the static binaries (`packaging/ci/build-tools-pkgs.sh`), uploads it to the Debian and RPM registries (`dmzd-testing`), and
installs it on Debian 13 and 12, Ubuntu 24.04, Fedora 43 and CentOS Stream 9 (job `tools-install`); client steps in
docs/install/INSTALL-OTHER.md. Still open: the daemon packages on those distributions, and a stable channel for dmzd-tools there.

## Open items, 2026-11-16

The open items after the release candidate `v1.37.7-rc1` are in [NEXT-RELEASE.md](NEXT-RELEASE.md).
