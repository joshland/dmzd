# dmzd implementation plan

The order in which dmzd is built, from an empty repository to the parity milestone (Q-CORE-1), and what comes after. Each task names its spec files (all under
`../dmz-formula/docs/spec/`), what "done" means, and how it is tested. Work top to bottom; a task may start when the tasks it needs are done. Tick a task here in the
commit that finishes it.

Spec files: 01 config, 02 validation, 03 network, 04 firewall, 05 DHCP, 06 DNS, 07 IPv6, 08 VPN, 09 BIRD, 10 HA, 11 shared WAN, 12 apply, 13 CLI, 14 logging,
15 security, 16 paths, 17 not built. The formula's Python is the origin of each requirement, not the model to copy: `dmz/schema.py` (validation), `dmz/model.py`
(the derived model), `dmz/render/*.py` (renderers), `dmz/ctl/*.py` (dmzctl), `roles/dmz/` (the apply engine). Names there are not normative (spec README 0).

## Versioning

dmzd starts at 1.0.0. A significant change raises the patch (1.0.1); a big feature raises the minor (1.1.0). The version lives in one place,
`internal/version/version.go` (`Version`; release builds may override it with `-ldflags -X`), and the commit that earns a bump changes it.
The parity milestone is 1.0.0 as scaffolded; tasks after it bump as above.

## How everything is tested

- **Golden tests**: for each `reference/examples/**/*.yml`, dmzd's plan equals `reference/golden/<name>/` byte for byte (every file, and `plan.json`). The test lists
  missing, extra and differing files and the first differing line. A renderer that is not written yet is skipped by component, not by example, so the test shows
  progress per component.
- **Error goldens**: for each `reference/golden_errors/<case>.yml`, dmzd's validation errors equal `<case>.errors`, in order.
- **Differential tests**: `tools/pyref.py` renders or validates any config with the formula. Mutate the examples (drop keys, change values, add zones, tunnels,
  VLANs) and compare dmzd with pyref. This finds the branches no golden covers (spec files list them as "no golden").
- **Unit tests** per requirement where neither golden covers it, named after the R-id.

## Milestone 1: parity

- [x] **T0 Scaffold.** Module, layout, licence, `reference/` and its sync, `tools/pyref.py`, the golden and error-golden harnesses (skipping), `make check`.
- [x] **T1 Loading** (01 R-CFG-1 to 4; Q-CFG-1). Read `gateway.yml` with YAML 1.1 semantics: `yes`/`no`/`on`/`off` are booleans, an unquoted all-digit `a:b:c` is
  a base-60 integer, `dnssec: off` is false. Pick the library by testing these cases (and anchors, merge keys, duplicate keys) against `pyref`; record the choice in
  docs/DEPS.md. Then every reference example validates against `reference/gateway.schema.json` (a JSON Schema 2020-12 library, also in DEPS.md). Null and non-string handling follows the reference as pinned; Q-CFG-2/3 change it in the formula first.
- [x] **T2 Validation** (02, R-VAL-1 to 432; 11.2 for the shared WAN). Every error golden passes, in order. The error format is `<path>: <text>`. Then differential
  tests on mutated configs. Needs T1.
- [x] **T3 The derived model** (01 section 4, R-CFG-30 onwards: parsing helpers, zone names, devices, default MACs, namespace names, address sets). Typed Go structs; no renderer reads raw YAML.
- [x] **T4 The plan** (12.1, 12.2; 16). The Plan type: files (path, content, mode, owner, group, component, notify, validate), services (name, component,
  enabled, state), packages, owned globs, VPN namespaces; serialised exactly as `plan.json` (see `../dmz-formula/tests/test_golden_v1.py` `snapshot`). `dmzd render
  --config F --out DIR` writes the golden layout.
- [x] **T5 Renderers**, one commit or more per component, golden tests going green per component, then differential tests:
  - [x] T5.1 network: `.link`, `.netdev`, `.network`, sysctl, modules, NIC tuning (03)
  - [x] T5.2 firewall: the hold ruleset and its systemd drop-in, the main ruleset, NAT, meters, flowtable (04, 15)
  - [x] T5.3 DHCP: Kea DHCPv4, hot standby (05)
  - [x] T5.4 DNS: dnsdist, Knot Resolver, overrides, forward zones, query-log journald namespace (06, 14)
  - [x] T5.5 IPv6 and 6in4 (07)
  - [x] T5.6 VPN: WireGuard namespaces, peer policy rules, the per-tunnel JSON (08)
  - [x] T5.7 BIRD (09)
  - [x] T5.8 HA: keepalived, conntrackd, the notify scripts (`notify.sh`, `wan.sh`, `ipv6.sh`, `bird-gate.sh` stay shell, rendered by dmzd) (10)
  - [x] T5.9 shared WAN: the guard's settings, macvlan, dhcpcd and its hook (11)
  Done when every golden directory matches.
- [x] **T6 The apply engine, part A** (12 R-APPLY-11 to 47). The formula's semantics: order (hold ruleset first), file install with validate commands, handlers,
  services, virtual-link teardown that spares the management link, stale removal by owned globs, secret files, freeing port 53 from resolved. All side effects go
  through one runner interface (exec, file system under a root prefix), so the engine is tested without root by recording the commands against the expectations in
  12. Q-APPLY-8's four defects are fixed here (dmzd), each listed in docs/DEVIATIONS.md.
- [x] **T7 Plan, apply, confirm** (12 part B, R-APPLY-48 to 53, with Q-APPLY-1 to 6): diff against observed state, the plan hash (Q-APPLY-5), the snapshot
  (Q-APPLY-2), the rollback timer (5 min default, every apply, auto-confirm over a new connection, one pending apply), rollback at boot (Q-APPLY-3), per node under HA
  (Q-APPLY-4), management device from the client address or explicit setting (Q-APPLY-6).
- [x] **T8 The HA guard** (11.1 to 11.10): the state machine with an injected clock (port 11.4's unit tests), the signed sync channel with the test vectors of
  11.10.1, the status JSON (11.10.3), takeback (11.5), the pivots (11.6). Absorbed into dmzd.
- [x] **T9 VPN enrolment and `vpn explain`** (08 R-ENR with the test vectors; R-VPN-26 with Q-FW-4: nft and explain agree, `explain --from IP`).
- [x] **T10 dmzctl** (13): output and exit codes as specified; unique-prefix long options (Q-CLI-1). Order: `validate`, `apply`, `status`, `ha`, `fw`, `conn`,
  `dhcp`, `dns`, `vpn`, `ipv6`, `monitor`, the rest. `dmz-setup` becomes a builder that keeps keys it does not ask about (Q-CLI-2).
- [x] **T11 dmz-client** (13, 08): enrolment blob decoding strict (Q-CLI-3, a deviation).
- [x] **T12 Packaging**: an Arch PKGBUILD for dmzd, dmzctl, dmz-client; it replaces the role's "tools" step (Q-APPLY-7).
- [ ] **T13 The rig.** Runs on the formula's runners (`impl=dmzd` in `rig-suite.yml`; the build clones this repo with the org secret `DMZD_CLONE_TOKEN`).
  Status 2026-10-28 (dmzd 1.3.1, runs 125 to 144): A, C, D green; B green (run 136); V fails identically with the formula (run 129), so it is a rig
  fault in the VLAN path (tagged frames from cli1 never reach hosta's `ens19`), not dmzd; W is intermittent: hostb's sw12 barrier reply is dropped by its
  underlay rule because its conntrack entry for the flow is gone (a mass userspace conntrack delete, process not yet identified), dmzd failed the barrier in 6 of 6 runs
  before the conntrack listeners were added and passed it in 4 of 5 after, the formula passed 2 of 2 (Q-RIG-3 in the formula's `docs/decision/`). Open: the rig VLAN path (owner), the W deleter (kprobe on
  `nf_ct_delete`), the `SW12.*.garp-isp` 3-vs-4 count. Parity needs V and W green.
- [ ] **T14 Tests** (docs/TESTING.md): the TEST-MAP of the formula's tests, the Go port of the missing ones, differential fuzzing against `tools/pyref.py`, netns tests, a rig smoke subset, then the soak and torture tests (cliw and cli1 over the VLAN trunk NICs).

## After parity (Core tier; PLATFORM-SPEC 16 and 19)

**First, once dmzd is approved (T13 green):** the renderer change of Q-FW-7: R-VPN-26 case 1 (a `permit <cidr>` into another tunnel's subnet goes through the inbound check) in `internal/render` and the vpn/firewall goldens, with its deviation row. `explain` already follows the rules.

Multi-zone HA (several LAN zones with HA; refused today by R-VAL-393, and keepalived/conntrackd read only the first zone) is wanted, not yet scheduled (owner, 2026-10-27): it needs its own requirement and decision first.

In this order unless the owner changes it: the single-ip lease and witness (11.14, R-SW-23 to 33; Q-LEASE-1 to 6; the standby route Q-HA-4), the admin WireGuard
overlay as the pair's control plane (Q-FEAT-4), the API, alerting (PLATFORM-ALERTING; Q-ALERT-1), schema v2 with the v1 migration (Q-MIG-1) and WAN address
providers (Q-FEAT-1), LAN IPv6 by prefix delegation (Q-FEAT-3), the WebUI and Terraform provider, ACME and DDNS, upgrades. DHCP relays (Q-FEAT-2) and Tailscale
are in the Next tier.

## Feature wishes (owner, not scheduled; each needs a requirement and decision first)

- IP ranges support (address ranges, not only CIDRs, wherever the config takes addresses).
- Port ranges in rules.

## Decisions that apply to dmzd only (deviations from the reference)

Listed in docs/DEVIATIONS.md when implemented: Q-APPLY-8 (apply-engine defects), Q-CLI-3 (strict enrolment decoding), Q-FW-4 (explain agrees with nft, where the
formula is not fixed), Q-HA-3 (WireGuard key sync), Q-FEAT-1 (extra static addresses on a DHCP WAN, after parity). Every other decided fix arrives through the
reference.
