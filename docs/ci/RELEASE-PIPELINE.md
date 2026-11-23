# Release pipeline: four tiers, fast artifacts, full proof

Status: **proposal** (2026-11-17, owner request: "clear smoke tests, early-release approval baseline, artifact creation, then full regression and feature tests ... prioritize the speed at which I can create artifacts from required changes for field testing, but I don't want to abandon the entire pipeline of complete feature tests"; "make infrastructure recommendations for any additional nodes which could improve the overall speed"). Nothing here is built except what section 6 marks as existing. Phase letters: [testing-phases.md](testing-phases.md). Release steps: [RELEASING.md](RELEASING.md).

## 1. What is slow today (measured 2026-11-17)

| Fact | Evidence | Cost |
|---|---|---|
| The CI runner runs **one job at a time**. The release run's jobs started one after another, each a few seconds after the last ended (gate 14:01-14:11, arch -14:18, binaries -14:20, four other-distro builds -14:46). The draft needs only verify + gate + arch + binaries, but waited for the other-distro jobs queued before it. | run 520; FORGEJO-SETUP.md ("`runner.capacity`") | release wall time **45 min**, critical path about **13 min** |
| `ci.yml` (9 jobs, 29 min of work) and `testing.yml` (7 min) start on every push and queue behind each other. | runs 518, 519 | a pushed fix is not testable for about 25 min |
| `testing.yml` (the per-push Arch package) **fails**: the org secret `DMZD_CI_GPG_KEY` is not set. | run 519 | no installable package per push today |
| `rig-single-suite.yml` (hostc, cli2, clic) is in concurrency group `rig`, the same group as `rig-suite.yml`. The shared resource is **rig 2**: `rig-suite.yml` phases A, C and N also use hostc and cli2 (two firewalls side by side), and cliw is the "internet" for both hostc and hosta in them. Only phases that touch rig 1 alone (B, D, E, H, J, R, V) share nothing with the single lane. | workflow files, RIG-NETWORK.md | T Y (12 min) waits behind every rig-suite run, including those that never touch hostc |
| Phase A is one 53-minute block list. The full core list is about 4 h in series. | runs 489-517 | the full proof dominates every cycle |
| Torture (1 h 45 min per rig) and the soak (2 h) hold the rigs; a field fix cannot get a rig run in that time. | this session | field fixes queue behind long runs |

## 2. The four tiers

| Tier | Name | Runs | Wall time (target) | Result | Who decides |
|---|---|---|---|---|---|
| **0** | **Smoke** | on every push to master: `make check` (fmt, vet, staticcheck, tests with -race), provider, freshness, python, validators, vuln report. Plus one **rig smoke** (new): single node hostc + cli2 (T, light) and `phases: A; only A: apply clients lanfw nat; he: off` | CI 10 min; rig smoke 10 min | green or red | automatic |
| **1** | **Early-release baseline** | smoke, plus the **change-matched rig phases** (section 3) and the always-on core: **B C D V** (HA failover, VPN, dead-man, VLAN) on rig 1 ‖ **N K** on rig SA, then **T Y** on the single node | 35 min (rig 1 and rig SA in parallel) | "fit for field testing" | owner approves |
| **2** | **Artifact** | the packages, tarballs, provider, SHA256SUMS from the **same commit** that passed tier 1; a pre-release tag `vX.Y.Z-field.N`; notes list exactly which tiers passed | 13 min after approval (section 5: 45 today) | a signed draft, marked "baseline" | owner signs and publishes |
| **3** | **Full regression and features** | every remaining phase, two lanes in parallel, then the mesh-class runs alone | about 3 h (4 h in series today) | the evidence file `docs/release-evidence/vX.Y.Z.md` | owner promotes to `vX.Y.Z` |
| **4** | **Torture and soak** | phase S: torture on rig 1 and rig SA, then the 2 h soak, `he: on` | 4 h, overnight | a soak report in `docs/old-docs/soak/` | owner, before a major or minor release |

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
3. **Three groups: `rig-1`, `rig-2`, `rig-sa`** (owner: only the end-to-end runs should span rigs). The single lane becomes `rig-2`. Rig 1-only phases (B C D V as far as they use hosta/hostb/cli1/cliw, E, H, J, R) go in `rig-1`. The phases that use two rigs today (A, C and N use hostc beside hosta) are split by node (`only` options already exist) or run with the single lane's own coordinator clic standing in for cliw on the hostc side, as T already does. The mesh-class runs stay manual and exclusive. Saves 12 to 30 minutes per full cycle and makes `rig-1` and `rig-2` runs parallel.
4. **A dedicated smoke rig: one more VM triple** (a firewall, a client and an "internet" node, 4 vCPU and 4 GB each, a copy of rig 2's wiring on its own isonet). Tier 0's rig smoke and tier 1's single-node phases run there, **always free**, so a field fix never waits behind a 2-hour soak or torture. This is the single change that makes "artifact in under an hour at any time" true.
5. **A second HA pair, "rig 1b"** (two firewalls, two clients, a coordinator; the same wiring as rig 1). Phase A (53 min) can then be split by block (`only A: ...` already exists) across two rigs; B C D V and H J run beside each other. Tier 3 drops from about 200 to about 120 minutes. Worth it once the field cycle is regular.
6. **Test the CI packages, not a separate build.** Measured: the per-run build on cliw takes under a minute (nine `go build` lines in 6 s on a warm cache), so this is for **fidelity**, not speed: the rig installs binaries only (`dmzd_build.py fetch` copies them to /usr/bin), so the units, tmpfiles, hook path and scripts that the package ships are not exercised on a rig today. Design in the reply of 2026-11-17: `testing.yml` writes a manifest per commit (package names, URLs, sha256); the coordinator downloads and verifies them, nodes `pacman -U`; the source build stays as `impl: source`.
7. **A build cache on the CI runners, and a prebuilt CI image.** Measured in run 518: `check` spends 47 s in `pacman -Syu` (Go, zig, python, base-devel), 27 s in checkout, then about 8 min compiling and testing with -race; the module downloads are 9 small modules. The big wins are a bind-mounted **Go build cache** (`/root/.cache/go-build`) and a **prebuilt CI image** with the toolchain installed (the 47 s per job times nine jobs is about 7 of the 29 minutes). The module cache (`/root/go/pkg/mod`) is the small part. Runner config: `container.options` with `-v` mounts and `container.valid_volumes`. **Built:** `packaging/ci/prepare-ci-node.sh` and `packaging/ci/Dockerfile.ci` (run as root on each CI node; `plan` shows the steps, `runner` prints the config lines; the workflows switch to the image after every `docker` node has it).
8. **Hurricane Electric tunnel data.** Four Forgejo values: `DMZ_RIG_HE` and `DMZ_RIG_HE_SA` (JSON; variables or secrets, the workflows read `vars.NAME || secrets.NAME`) and the update keys `DMZ_RIG_HE_UPDATE_KEY` and `DMZ_RIG_HE_SA_UPDATE_KEY` (secrets). What each holds, which rig uses it and the node-side file store that `tests/rig/hesecrets.py` falls back to are in the table in [RIG-ACCESS.md](RIG-ACCESS.md) ("The real Hurricane Electric tunnels"). With nothing set, `he: on` runs with the documentation addresses of `tests/rig/he.json`. Before a long run, dispatch `he-secrets-check.yml` (read-only, own concurrency group): it prints PASS or FAIL per value and never the value.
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
