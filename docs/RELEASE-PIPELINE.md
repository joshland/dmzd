# Release pipeline: four tiers, fast artifacts, full proof

Status: **proposal** (2026-11-17, owner request: "clear smoke tests, early-release approval baseline, artifact creation, then full regression and feature tests ... prioritize the speed at which I can create artifacts from required changes for field testing, but I don't want to abandon the entire pipeline of complete feature tests"; "make infrastructure recommendations for any additional nodes which could improve the overall speed"). Nothing here is built except what section 6 marks as existing. Phase letters: [testing-phases.md](testing-phases.md). Release steps: [RELEASING.md](RELEASING.md).

## 1. What is slow today (measured 2026-11-17)

| Fact | Evidence | Cost |
|---|---|---|
| The CI runner runs **one job at a time**. The release run's jobs started one after another, each a few seconds after the last ended (gate 14:01-14:11, arch -14:18, binaries -14:20, four other-distro builds -14:46). The draft needs only verify + gate + arch + binaries, but waited for the other-distro jobs queued before it. | run 520; FORGEJO-SETUP.md ("`runner.capacity`") | release wall time **45 min**, critical path about **13 min** |
| `ci.yml` (9 jobs, 29 min of work) and `testing.yml` (7 min) start on every push and queue behind each other. | runs 518, 519 | a pushed fix is not testable for about 25 min |
| `testing.yml` (the per-push Arch package) **fails**: the org secret `DMZD_CI_GPG_KEY` is not set. | run 519 | no installable package per push today |
| `rig-single-suite.yml` (hostc, cli2, clic) is in concurrency group `rig`, the same as rig 1, though it shares no node with it. | workflow files | T Y (12 min) waits behind B C D V (22 min) |
| Phase A is one 53-minute block list. The full core list is about 4 h in series. | runs 489-517 | the full proof dominates every cycle |
| Torture (1 h 45 min per rig) and the soak (2 h) hold the rigs; a field fix cannot get a rig run in that time. | this session | field fixes queue behind long runs |

## 2. The four tiers

| Tier | Name | Runs | Wall time (target) | Result | Who decides |
|---|---|---|---|---|---|
| **0** | **Smoke** | on every push to master: `make check` (fmt, vet, staticcheck, tests with -race), provider, freshness, python, validators, vuln report. Plus one **rig smoke** (new): single node hostc + cli2 (T, light) and `phases: A; only A: apply clients lanfw nat; he: off` | CI 10 min; rig smoke 10 min | green or red | automatic |
| **1** | **Early-release baseline** | smoke, plus the **change-matched rig phases** (section 3) and the always-on core: **B C D V** (HA failover, VPN, dead-man, VLAN) on rig 1 ‖ **N K** on rig SA, then **T Y** on the single node | 35 min (rig 1 and rig SA in parallel) | "fit for field testing" | owner approves |
| **2** | **Artifact** | the packages, tarballs, provider, SHA256SUMS from the **same commit** that passed tier 1; a pre-release tag `vX.Y.Z-field.N`; notes list exactly which tiers passed | 13 min after approval (section 5: 45 today) | a signed draft, marked "baseline" | owner signs and publishes |
| **3** | **Full regression and features** | every remaining phase, two lanes in parallel, then the mesh-class runs alone | about 3 h (4 h in series today) | the evidence file `docs/release-evidence/vX.Y.Z.md` | owner promotes to `vX.Y.Z` |
| **4** | **Torture and soak** | phase S: torture on rig 1 and rig SA, then the 2 h soak, `he: on` | 4 h, overnight | a soak report in `docs/soak/` | owner, before a major or minor release |

The order is the owner's: smoke, baseline, artifact, then the full pipeline. **A field artifact exists after tier 1; the release `vX.Y.Z` is the same commit after tier 3.** A defect that tier 3 finds goes into the next `-field` build; it never changes a tag.

## 3. Which phases a change needs in tier 1

The baseline always runs `B C D V`, `N K` (rig SA) and `T Y`. A change adds the phases that exercise what it touched; the file is `tests/rig/changemap.json` (to build), matched on the paths of the diff since the last green build:

| Path touched | Adds |
|---|---|
| `internal/render/firewall*`, `nat*`, `internal/validate` | `A` |
| `internal/render/keepalived*`, `internal/ha`, `bird-gate`, `haguard` | `H R` (rig 1), `W L` (rig SA) |
| `internal/render/routing*`, `bird*`, `internal/model/routing*` | `H Y` |
| `internal/dns*`, `internal/dhcp*`, `kea*` | `K` (already in the baseline), `N` |
| `internal/render/vpn*`, `wireguard*`, `tunnel*` | `C M X` |
| `internal/webbs` | `J` (and the browser tests in CI) |
| `internal/render/network*`, links, VLAN | `V U` |
| docs, tests, `contrib`, packaging only | no rig phase; tier 0 and the package build |

Tier 3 always runs everything, so a wrong row in the map costs time, never coverage.

## 4. Tier 3 as two lanes

| Lane | Group | Phases | Minutes |
|---|---|---|---|
| rig | `rig` | A 53, H J 18, R 20, E 15, Z 30 (reboots: owner's go) | about 140 |
| rig SA | `rig-sa` | W L 50, R 20, K 20 | about 90 |
| alone, all rigs | both | M 5, X 8, F G 25, P Q 19 | about 60 |

About 200 minutes with the two lanes in parallel and the mesh-class runs after them. The chain scripts used this week do exactly this; they move from the scratchpad into `tests/rig/tier.py` (dispatch, wait, fetch the logs, print one RESULT line, write the evidence file), so `tier.py baseline` and `tier.py full` are single commands.

## 5. Infrastructure recommendations, in order of value per cost

1. **CI runner capacity 3 to 4** (a setting, no new hardware). The release drops from 45 to about 13 minutes (verify, then gate 10 min in parallel with arch 7 and binaries 2, then the draft). `ci.yml` drops from about 25 to about 11 (check 9, fuzz 10 in parallel). A pushed fix is then testable in 11 minutes. Check memory for the Go builds and the -race tests first (probably 4 GB each).
2. **Set the org secret `DMZD_CI_GPG_KEY`** (Q-PKG-6, yours): `testing.yml` then publishes an Arch package to `dmzd-testing` on every push in 7 minutes. **That is the fastest field artifact there can be**: no tag, no draft, installable with pacman. Tier 2 is then for signed, named builds.
3. **Move `rig-single-suite.yml` to its own concurrency group** (`rig-single`; a one-line change plus the generator). T Y, U run beside B C D V and H J. Saves 12 to 30 minutes per full cycle. The mesh-class runs stay manual and exclusive, as today.
4. **A dedicated smoke rig: one more VM triple** (a firewall, a client and an "internet" node, 4 vCPU and 4 GB each, a copy of rig 2's wiring on its own isonet). Tier 0's rig smoke and tier 1's single-node phases run there, **always free**, so a field fix never waits behind a 2-hour soak or torture. This is the single change that makes "artifact in under an hour at any time" true.
5. **A second HA pair, "rig 1b"** (two firewalls, two clients, a coordinator; the same wiring as rig 1). Phase A (53 min) can then be split by block (`only A: ...` already exists) across two rigs; B C D V and H J run beside each other. Tier 3 drops from about 200 to about 120 minutes. Worth it once the field cycle is regular.
6. **Build the binaries once.** Each rig phase compiles dmzd on every node ("go build ./cmd/dmzd" at the start of each job; it also downloads Go 1.27 when the node's is older). Installing the package that `testing.yml` already built, with its checksum, saves the compile on each node and makes the rig test the artifact that ships. To measure first: the minutes between a job's start and its first check.
7. **A Go module and build cache on the CI runners** (a mounted volume or a local proxy). FORGEJO-SETUP.md says each job downloads the modules again; with capacity 4 that is four downloads at once.
8. **Set `DMZ_RIG_HE` and `DMZ_RIG_HE_SA`** (the Hurricane Electric tunnel data, yours): M and the `he: on` torture then test the real tunnels. Until then they use documentation addresses.
9. **A second Loki/Alloy-fed rig dashboard** is not needed: the evidence is already in Loki.

Order of work: 1 and 2 (settings, today), 3 (an hour), then 4 (one VM triple), then `tier.py` and the change map (a day), then 5 and 6 when the cycle is routine.

## 6. What exists and what to build

| Piece | State |
|---|---|
| `ci.yml`, `testing.yml`, `release.yml` (draft from tag), signing scripts | exists |
| Light rig runs (`only A: ...`, `phases: ...; he: off`) | exists |
| Chain scripts (dispatch, wait, fetch, RESULT) | exists, in the scratchpad; to move to `tests/rig/tier.py` |
| `tests/rig/changemap.json` and `tier.py baseline|full|smoke` | to build |
| `docs/release-evidence/vX.Y.Z.md`, written by `tier.py` | to build |
| Pre-release tag `vX.Y.Z-field.N` handled by `release.yml` (`-rc` exists; `-field` needs the same rule and the "baseline" label) | to build |
| Tier 0 rig smoke (`T` light plus `A` light) | to define and time; no run measured yet |

## 7. For the owner

- Approve the tier names and the tier 1 content (section 2). I recommend `B C D V`, `N K`, `T Y` plus the change-matched phases: 35 minutes, covering failover, VPN, the dead-man timer, DHCP and DNS under load, the API and the single node.
- Items 1 to 3 and 8 of section 5 are settings you or I can change; 2 and 8 are your secrets.
- Item 4 (a smoke rig) and item 5 (rig 1b) need VMs on the Proxmox host; say if you want a provisioning plan in the style of `rig-provision.yml`.
