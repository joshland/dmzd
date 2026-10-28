# dmzd test plan

How dmzd is tested, from a unit test on a laptop to the six-node rig. It is derived from the formula's plan
(`../dmz-formula/docs/TEST-PLAN.md`, feature map `FEATURE-MAP.md`, results `TEST-RESULTS.md`) and keeps its test ids, because **the first
milestone is parity** (Q-CORE-1): every check the formula passes, dmzd passes with the same ids. The rig itself (nodes, addresses, phases) is
described once, in the formula's plan sections 1.1 to 1.9 and in [RIG-NETWORK.md](RIG-NETWORK.md); this file says what is different for dmzd and
what dmzd adds. Rules for reaching the rig: [RIG-ACCESS.md](RIG-ACCESS.md).

## 1. Principles

1. **The pinned reference is the oracle.** `reference/` (goldens, error goldens, examples, schema) and the formula's Python (`tools/pyref.py`,
   `pyrender.py`, `pymodel.py`, `pyvalidate.py`, `yamldump.py`) decide what is right. A difference is dmzd's bug, unless a decision record
   says "dmzd only" (then it is in [DEVIATIONS.md](DEVIATIONS.md) and has its own test, see 3.9).
2. **Cheapest tier first.** A check that can run without root, a network or a VM runs in tier 0. The rig confirms behaviour of the real system
   (kernel, nftables, networkd, Kea, dnsdist, WireGuard); it is not where logic is debugged.
3. **Every requirement has a test that names it.** Test names carry the id: `TestHold_RFW6_LanExcludesUnderlay`, `TestScalars_RCFG2`. A
   requirement marked "no golden" in the spec gets a unit or differential test; a requirement the rig alone can show gets a rig id (section 4).
4. **Mutate, do not hand-pick.** Goldens cover the examples. The branches between them are found by differential tests that mutate the
   examples (delete a key, set it to a wrong type, add an unknown key, add zones, tunnels, VLANs) and compare with the formula.
5. **No surprises on shared hardware.** Tier 3 runs only with the owner's go (RIG-ACCESS.md): a dry run first, never `--force`, `--confirmed`
   only for a run the owner approved by name. The rig is shared with the Ansible formula.

## 2. Tiers

| Tier | Where | Needs | Run by | Gate |
|---|---|---|---|---|
| 0 | the checkout | Go, optional python3 + PyYAML + `../dmz-formula` | `make check` (every commit) | must pass before every commit |
| 0d | the checkout | as tier 0 | `DMZ_DIFF_FULL=1 go test ./...` | before a milestone, and after a change to validate, model or a renderer |
| 1 | netns lab (one machine, root) | Linux, nft, `ip netns` | `make lab` (to be written, T6/T8) | before tier 3 |
| 2 | system lab (VM or container, root) | systemd, the real daemons | `make syslab` (to be written) | before tier 3 |
| 3 | the rig, via Forgejo Actions | the owner's go | `ci_run.py` per RIG-ACCESS.md | parity (T13), releases |

### Tier 0: what exists and what it covers

| Test | Area | Spec | Status |
|---|---|---|---|
| `internal/config` YAML 1.1 table, mapping order, differential vs PyYAML on the examples, error cases and a corpus; schema validation of every example | loading | 01 R-CFG-1 to 4, 46 | done |
| `internal/validate` error goldens (93), examples valid, differential on about 13000 mutated configs, no-crash inputs | validation | 02 R-VAL-1 to 432 | done |
| `internal/model` differential on about 1600 valid configs (every field and derived property) | model | 01 R-CFG-29 to 45 | done |
| `internal/plan` rebuild of every golden `plan.json` byte for byte | plan | 12 R-APPLY-5, 9; 16 | done |
| `internal/golden` per-component render goldens, all 18 examples, then byte-for-byte | renderers | 03 to 11, 14, 15 | done (T5): 18 of 18 byte for byte, plan.json included |
| per-renderer differential tests (Go against `pyrender.py`) | renderers | as above | done (T5): about 1500 valid configs per renderer family, no differences |

### Tier 0: to write (with their tasks)

| Test | Task | Source to port or oracle |
|---|---|---|
| apply engine against a recording runner (exec, file system under a root prefix): order, hold ruleset first, handlers, validate commands, stale removal, virtual-link teardown that spares the management link, secrets, port 53 (done; plus a differential test against the Ansible role, `DMZ_DIFF_ANSIBLE=1`) | T6 | `roles/dmz/` and `tests/test_ansible_role.py`, `test_netlinks.py`, `test_render_services.py`; the expectations table in 12 |
| plan / apply / confirm: plan hash, snapshot, rollback timer (5 min, one pending apply), rollback at boot, management device (done, with a fake clock and runner); auto-confirm over a new connection is the client's (T10) | T7 | 12 part B, Q-APPLY-1 to 6; a fake clock and a fake runner |
| HA guard state machine with an injected clock; signed sync channel vectors; status JSON; takeback; pivots (done; replay-differential against the formula's Machine on about 27000 steps) | T8 | `tests/test_haguard.py`, 11.4 and the vectors of 11.10.1 |
| enrolment blob and `vpn explain`: vectors, strict decoding (Q-CLI-3), nft and explain agree (`explain --from IP`) | T9 | `tests/test_vpn_enroll.py`, `test_ctl_vpn.py`, 08 R-ENR |
| `dmzctl` contract: output text and exit codes per command, unique-prefix long options, `dmz-setup` keeps keys it does not ask about (done: per-command tests on a recording runner, and differential tests that run the formula's `bin/dmzctl`, `dmz-setup`, `dmz-client`, `dmz-vpn` on the same inputs) | T10 | `tests/test_ctl_*.py`, `test_dmz_setup.py`, 13 |
| `dmz-client` (done, with a differential test against `bin/dmz-client`) | T11 | 13, 08 |
| fuzz targets (loader, validator, endpoint and enrolment decoders) | T2, T9 | go test fuzzing; seed corpus from `reference/golden_errors/` |
| deviation tests: one per entry of DEVIATIONS.md (Q-APPLY-8's four defects, Q-CLI-3, Q-FW-4, Q-HA-3, Q-CFG-2 null handling) | with each | the decision records |

### Tier 1 and 2: the labs

The formula's lab tests become Go tests behind a build tag (`//go:build lab`) so that `make check` stays root-free:

- **netns lab** (formula `tests/test_netns_rules.py`, `test_live_lab.py`): load the rendered hold and main rulesets into network namespaces and probe
  them (spoofed source, stray ACK, invalid state, ICMP types, port forwards, zones, VPN namespace rules). It checks rendered text against the
  real kernel, which the golden files cannot. Needs root and nft.
- **system lab** (VM or container with systemd): apply with the real engine on a scratch root, run the unit files through `systemd-analyze verify`,
  `nft -c`, `kea-dhcp4 -t`, `dnsdist --check-config`, `kresctl validate`, `bird -p`, `keepalived -t`, `wg` parse. These are the `validate` commands of
  `plan.json`; the lab proves they accept every golden file.

## 3. Coverage by area

Each row: the formula's test source to port, the dmzd layers, the rig ids (section 4). "Diff" is a differential test against the formula.

| Area | Spec | Formula tests to port | dmzd layers | Rig ids |
|---|---|---|---|---|
| 3.1 Config loading | 01 | `test_examples`, `test_json_schema` | unit, diff, schema | B1 |
| 3.2 Validation | 02 | `test_golden_errors`, `test_multi_lan` | goldens, diff, fuzz | B2, B3 |
| 3.3 Network (links, VLAN, bond, bridge, sysctl, NIC tuning) | 03 | `test_links`, `test_netlinks`, `test_render_core` | goldens, diff, system lab | D1 to D9, V1 to V13 |
| 3.4 Firewall | 04, 15 | `test_netns_rules`, `test_security_fixes`, `test_render_core` | goldens, diff, netns lab | E1 to E12, F1 to F13, G1 to G6 |
| 3.5 DHCP | 05 | `test_render_services` | goldens, diff, system lab | H1 to H11 |
| 3.6 DNS and logging | 06, 14 | `test_dns`, `test_ctl_dns` | goldens, diff, YAML emitter vs PyYAML | I1 to I8, N* |
| 3.7 IPv6 and 6in4 | 07 | `test_ipv6`, `test_tunnel6`, `test_ha_ipv6` | goldens, diff | S0 to S5, T0 to T5, `V.H*` |
| 3.8 VPN and enrolment | 08 | `test_vpn_enroll`, `test_ctl_vpn` | goldens, diff, vectors, explain parity | K1 to K13 |
| 3.9 BIRD | 09 | `test_bird_fixture` | goldens, diff, `bird -p` | J, K10 |
| 3.10 HA and shared WAN | 10, 11 | `test_haguard`, `test_shared_wan`, `test_ha_ipv6` | goldens, diff, state machine, vectors | L-ha, SW0 to SW* (phase W) |
| 3.11 Apply and confirm | 12 | `test_ansible_role`, `test_rig_netconf` | recording runner, fake clock | C1 to C7, A8 |
| 3.12 CLI | 13 | `test_ctl_diag`, `test_dmz_setup` | contract tests | M |
| 3.13 Security | 15 | `test_security_fixes` | goldens, netns lab, fuzz | E, A-series preflight |
| 3.14 Deviations | docs/DEVIATIONS.md | | one test each | the row's rig id, if any |

## 4. The rig

### 4.1 What changes for dmzd

The formula's rig deploys the checkout and runs the Ansible role. For dmzd (T13) the workflow gets an input that **deploys a dmzd build** (the
binaries from `make build`, or the Arch package of T12) instead of running the role; every phase then runs unchanged. Nothing else about the
rig changes: same nodes (hosta, hostb, hostc, cli1, cli2, cliw), same addressing (RIG-NETWORK.md), same barrier coordinator on cliw, same safety
rules (dead-man timer, staged copy, cleanup jobs).

### 4.2 Phases and the order of proof

Phases and ids are the formula's (its plan 1.8 and 3). The order for dmzd is the order of risk:

| Order | Phase | Proves | Needs |
|---|---|---|---|
| 1 | inventory (`rig-inventory`, read-only) | the six nodes are reachable and unchanged | nothing but the owner's go |
| 2 | A (hosta, hostc DUTs; cli1, cli2, cliw) | apply, network, firewall, DHCP, DNS, logging, `dmzctl` smoke | tier 0 to 2 green |
| 3 | D (A8 rollback) | the dead-man timer restores the node | phase A green |
| 4 | V (VLAN, `.he` opt-in) | links and VLAN filtering, virtual-link teardown | A green |
| 5 | C (VPN: enrolment, policy matrix, `explain` parity, rotation, s2s, isolation, BGP) | the VPN stack end to end | A green |
| 6 | B (hosta + hostb HA, VRRP failover, Kea hot standby) | HA pair | A green |
| 7 | W (shared WAN port, fake ISP on cliw) | the guard, takeback, pivots | B green |
| 8 | E (C3 reboot persistence, `c3:` line, never in the committed SUITE) | boot behaviour, rollback at boot (Q-APPLY-3) | owner's go per run |

A stage is green when it passes twice in a row with a clean restore between runs; differences between two runs are flagged flaky and
quarantined, not retried silently (formula plan 4).

### 4.3 What the rig needs that it does not have yet

- **Multi-LAN and zone tests** need a second LAN NIC (`ens21`) on a DUT and its client; RIG-NETWORK.md lists this as open. Until it exists,
  multi-zone behaviour is covered by tier 0 to 2 only. The owner decides which nodes get the NIC before the suite for it is written.
- **hostc in HA** needs a third NIC (not planned).
- **Bare-metal-only items** (bonding, LACP, real trunks, NIC tuning) stay out of the rig: `../dmz-formula/docs/BARE_METAL.md`.
- Deviation checks that have a rig-visible effect (Q-APPLY-8 apply-engine defects, rollback timer behaviour, per-node confirm under HA) get new
  ids in the dmzd block `Z.*` of the suite when T6/T7 land.

### 4.4 Running it (rules for the agent and for humans)

Follow RIG-ACCESS.md to the letter. In short: read with ci-audit; before any dispatch run `--dry-run` and ask the owner; one run at a time;
suite runs apply configuration to the nodes, so the owner says go for each; `rig-stage1`, `rig-reboot`, `rig-provision`, `rig-network` need
`--confirmed` and the owner's explicit go for that run. Keep each wait under ten minutes. Count checks with
`grep " TEST .* PASS"`; a suite job exits non-zero when any check fails.

## 5. Exit criteria

| Milestone | Criteria |
|---|---|
| each commit | `make check` |
| each task of PLAN.md | its tier-0 tests named in section 2 pass; DEVIATIONS.md updated when it differs from the reference |
| parity (Q-CORE-1) | all goldens and error goldens byte-identical; `DMZ_DIFF_FULL=1 go test ./...` green; tier 1 and 2 green; rig phases A B C D V W green twice, with the same ids and counts as the formula's last full run (TEST-RESULTS.md) |
| after parity | the Core-tier features (lease and witness, admin overlay, API, alerting) each add their own rows here before they are built |

## 6. Order of work

1. Finish T5 (renderers): each renderer ends with its golden component green and its differential test green.
2. T6 and T7 with the recording runner and the fake clock (tier 0), then the netns lab (tier 1) over the rendered rulesets.
3. T8 to T11 with their vectors and contract tests.
4. The system lab (tier 2) once the engine can run on a scratch root.
5. T12 packaging, then T13: the deploy input for the rig workflow and the owner-approved runs in the order of 4.2.
6. Keep this file in step: when a task lands, move its row from "to write" to "done".

## 7. Open points

- Who owns the `Z.*` rig ids and where the dmzd-only suite lives (`tests/rig/` of this repository or the formula's): needs the owner's decision
  when the rig is shared with a second code base.
- The formula's `TEST-RESULTS.md` is the baseline of "same ids, same counts"; refresh it from the first dmzd full run.
- Whether the lab tiers run in CI once CI exists (CI will be added later).
