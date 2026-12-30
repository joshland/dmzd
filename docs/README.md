# dmzd documentation

Four guides, each sorted by priority: read from the top, stop when you have what you need. Every document lives in exactly one of them.

| Folder | For | Start with |
|---|---|---|
| [install/](#install-guides) | putting dmzd on a box or a pair | [FIELD-RUNBOOK.md](install/FIELD-RUNBOOK.md) |
| [admin/](#admin-guides) | running a box: changes, monitoring, troubleshooting | [FIELD-OPERATIONS.md](admin/FIELD-OPERATIONS.md) |
| [dev/](#development-guides) | changing dmzd itself | [../CLAUDE.md](../CLAUDE.md), then [spec/README.md](spec/README.md) |
| [ci/](#ci-and-test-guides) | builds, releases, the test rigs | [ci/CI.md](ci/CI.md) |
| [investigation/](investigation/README.md) | open field symptoms not yet understood: sightings and the evidence wanted | [investigation/README.md](investigation/README.md) |

## Install guides

| # | Document | What it is for |
|---|---|---|
| 1 | [install/FIELD-RUNBOOK.md](install/FIELD-RUNBOOK.md) | **The bring-up of one standalone box**, step by step (takeover first, provisioning, confirm) |
| 2 | [install/QUICKSTART.md](install/QUICKSTART.md) | The short path for each shape: one firewall, a shared-WAN pair, a VIP pair |
| 3 | [install/HA-SETUP.md](install/HA-SETUP.md) | Two nodes as a pair from the start: VIP or shared WAN, the checks, `ha.vip.zones` |
| 4 | [install/HA-ADD.md](install/HA-ADD.md) | Adding a second node with one command over ssh (`dmzctl ha add`, shared WAN) |
| 4 | [install/HA-CONVERT.md](install/HA-CONVERT.md) | Turning a running standalone box into a pair |
| 4 | [install/SENSE-HA-TAKEOVER.md](install/SENSE-HA-TAKEOVER.md) | Replacing an OPNsense or pfSense HA pair one box at a time, from installed Arch or Debian boxes: the secondary held, the cutover, the old primary on a VLAN trunk set up with `dmzctl links` and `links role` (worked example), pairing (`ha hold`, Q-HA-60, Q-CLI-28) |
| 5 | [install/WEBBS-IMPORT.md](install/WEBBS-IMPORT.md) | Cutting over from OPNsense or pfSense (the browser import) |
| 6 | [install/BOOTSTRAP.md](install/BOOTSTRAP.md) | `dmzctl bootstrap`: drafting the config from the box, `--join` for the second node |
| 7 | [install/INSTALL.md](install/INSTALL.md) | Background: packages, what the install puts where |
| 7 | [install/TWO-FILES.md](install/TWO-FILES.md) | The two configuration files: `node.yml` (this node) and `dmzd.yml` (the rest), who writes them, splitting an old `gateway.yml` |
| 7 | [install/INTERFACES.md](install/INTERFACES.md) | `dmzctl iface`: list the NICs and their roles, move a role to another NIC, add or release a LAN zone, by name, never by MAC |
| 8 | [install/INSTALL-ARCH.md](install/INSTALL-ARCH.md) | Trusting the package signatures on Arch (`SigLevel = Required`) |
| 8 | [install/INSTALL-OTHER.md](install/INSTALL-OTHER.md) | dmzd-tools (dmzctl, dmz-mcp) on Debian, Ubuntu, Fedora, CentOS Stream and RHEL: apt and dnf; the daemon on Fedora 43 (dnf, testing) |
| 9 | [install/ADMIN-SETUP.md](install/ADMIN-SETUP.md) | From a bare box to Terraform-ready |
| 10 | [install/PRODUCTION-FIRST-PAIR.md](install/PRODUCTION-FIRST-PAIR.md) | The plan for the first production pair (shared-HA, internal BGP, relay, DNS) |
| 11 | [install/FIREHOL-WHITEPAPER.md](install/FIREHOL-WHITEPAPER.md) | White paper: replacing a hand-built FireHOL, keepalived, conntrackd and HAProxy pair with a dmzd split-ha pair: what was wrong, how the rules translate, the swap |

## Admin guides

| # | Document | What it is for |
|---|---|---|
| 1 | [admin/FIELD-OPERATIONS.md](admin/FIELD-OPERATIONS.md) | **Every everyday change, each one tested**: port forwards, SNAT, VIPs, growing a pair, BGP, DHCP relay, DNS names, MCP, cutover, linking a pair's API (`ha peer setup`) |
| 2 | [admin/FIELD-TEST.md](admin/FIELD-TEST.md) | What to run on a new box, and what to capture when something goes wrong |
| 2 | [admin/SPLIT-HA-FIELD.md](admin/SPLIT-HA-FIELD.md) | The split-ha field round: cabling, documents, bring-up, the failover tests and what to save |
| 3 | [admin/HOWTO-NETWORK.md](admin/HOWTO-NETWORK.md) | Interfaces, zones, static routes and access to the box |
| 4 | [admin/HOWTO-ROUTED-NETWORKS.md](admin/HOWTO-ROUTED-NETWORKS.md) | Networks behind a router: masquerade, SNAT, DHCP helpers |
| 5 | [admin/BGP.md](admin/BGP.md) | Internal BGP, including under HA |
| 5a | [admin/DDNS.md](admin/DDNS.md) | Dynamic DNS: a Route53 or Cloudflare name kept at the WAN address |
| 5a2 | [admin/IPSEC.md](admin/IPSEC.md) | IPsec site-to-site (IKEv2, route-based, strongSwan): a first tunnel, the keys, the secret files, status, metrics, the alert, HA |
| 5a3 | [admin/WIREGUARD-REMOTE-ACCESS.md](admin/WIREGUARD-REMOTE-ACCESS.md) | WireGuard remote access: the tunnel, its policy, a laptop with dmz-client, a phone (QR code or by hand), checking it |
| 5b | [admin/WITNESS.md](admin/WITNESS.md) | The lease witness `dmzd-witness`: what it is for, where to run it, how to set it up (the guard does not use it yet) |
| 6 | [admin/OBSERVABILITY.md](admin/OBSERVABILITY.md) | Metrics (scraping a node with Prometheus, step by step), alerts, dashboards |
| 7 | [admin/ALERT-CATALOGUE.md](admin/ALERT-CATALOGUE.md) | Every alert id: what it means, what to do |
| 8 | [admin/KEY-ROTATION.md](admin/KEY-ROTATION.md) | Rotating secrets and keys |
| 9 | [admin/REMOTE.md](admin/REMOTE.md) | `dmzctl --host` over SSH, a scope per key |
| 10 | [admin/MCP.md](admin/MCP.md) | `dmz-mcp`: dmzd's tools for an AI assistant |
| 11 | [admin/MAP.md](admin/MAP.md) | Map of dmzctl and the daemon: which command does what |
| 12 | [admin/config-defects/](admin/config-defects/README.md) | Host configuration defects dmzd detects (CD-n) and their fixes |
| 13 | [admin/SYSCTL-KEYS.md](admin/SYSCTL-KEYS.md) | Reference: every sysctl key dmzd manages (generated) |
| 14 | [admin/credentials-format.md](admin/credentials-format.md) | Reference: the credentials file format |
| 15 | [admin/MIGRATE-CHECK.md](admin/MIGRATE-CHECK.md) | `dmzctl migrate check`: the difference report of an OPNsense/pfSense migration (export, configuration, running node), beside the old box or after the cutover |
| 15 | [admin/SHARE-EXPORT.md](admin/SHARE-EXPORT.md) | `dmzctl migrate scrub`: an OPNsense/pfSense export without secrets, certificates or identifying details, to share in a bug report or a migration question |

## Development guides

The contract is in three folders that stay where they are, because the spec gate and every requirement id point at them:

| Folder | What |
|---|---|
| [spec/](spec/README.md) | **The spec**, area by area, requirement ids `R-<AREA>-n` (checked by `tools/specgate.py`) |
| [contracts/](contracts/) | Every interface between components or nodes |
| [decision/](decision/) | Owner decisions `Q-<AREA>-n` (history) |

| # | Document | What it is for |
|---|---|---|
| 1 | [dev/NEXT-RELEASE.md](dev/NEXT-RELEASE.md) | **What is open**: the next release, the frozen requests |
| 1a | [dev/COMPLETED-GOALS.md](dev/COMPLETED-GOALS.md) | Work taken out of NEXT-RELEASE once built (history, not a plan) |
| 2 | [dev/OPEN-QUESTIONS.md](dev/OPEN-QUESTIONS.md) | Decisions open and decided |
| 2a | [dev/ISSUES.md](dev/ISSUES.md) | Issues on git.ashbyte.com: the public and the private repository, `tools/forgejo-issues.py`, what an issue becomes |
| 3 | [dev/AUDIT-2026-11-21.md](dev/AUDIT-2026-11-21.md) | The audit and the milestones to the first field unit (the bring-up freeze ends at M3) |
| 4 | [dev/PLAN.md](dev/PLAN.md) | The implementation order |
| 5 | [dev/REMEDIATION_PLAN.md](dev/REMEDIATION_PLAN.md) | The remediation plan from the 2026-11-09 review |
| 6 | [dev/DEVIATIONS.md](dev/DEVIATIONS.md) | Where the output differs from the inherited goldens |
| 7 | [dev/GOLDEN-CHANGES.md](dev/GOLDEN-CHANGES.md) | The log of golden changes |
| 8 | [dev/DEPS.md](dev/DEPS.md) | Go modules and why each one is there |
| 9 | [dev/DEPENDENCIES.md](dev/DEPENDENCIES.md) | System packages by tier (generated from `packaging/deps.tsv`) |
| 9a | [dev/FEDORA-PLAN.md](dev/FEDORA-PLAN.md) | Feasibility and plan for dmzd on Fedora and the rig-fedora nodes (proposal, with proposed decisions) |
| 9b | [dev/DEBIAN-PLAN.md](dev/DEBIAN-PLAN.md) | Findings and ordered work for dmzd on Debian 13 and the rig-deb nodes (Q-PKG-9) |
| 9b | [dev/SENSE-PARITY-PLAN.md](dev/SENSE-PARITY-PLAN.md) | The *Sense core features (multi-WAN, `ifconfig set`, the rule model in four phases): decisions, state, order, how to resume |
| 9b | [dev/WITNESS-PLAN.md](dev/WITNESS-PLAN.md) | Plan and slice list for the single-ip lease and `dmzd-witness` (R-SW-23 to R-SW-33) |
| 10 | [dev/design/](dev/design/) | Design notes for features (overlay, routing, DNS names, sysctl schema, ...) |
| 10a | [dev/design/bgp-filters.md](dev/design/bgp-filters.md) | BGP loop protection (built) and the admin filter scheme: `remote_networks` allow/deny/learn, per-neighbor accept/announce/limits, effective-set output (Q-RTG-7, planned) |
| 10b | [dev/design/layered-state.md](dev/design/layered-state.md) | The layers of a node (OS to admin overlay), where a fault in one blocks others today, and the proposal: one state model, holds, one way forward (Q-CLI-24, decided C) |
| 10c | [dev/design/web-home.md](dev/design/web-home.md) | A web interface for running a simple firewall at home: the configuration categories in three tiers (everyday, set up once, CLI and Terraform only) and the open points for Q-WEB-14 (draft) |
| 10d | [dev/design/ui-transitions.md](dev/design/ui-transitions.md) | Page transitions in `/ui/`: a whirl-out and fan-in effect on tab change, its constraints (CSP, reduced motion) and the plan; parked until Kaleb's theme (draft) |
| 11 | [dev/arch/](dev/arch/) | Architecture diagrams of the three shapes |
| 12 | [dev/webbs-action-plan.md](dev/webbs-action-plan.md), [dev/mockups/](dev/mockups/) | The webbs flow and its mock-up |
| 13 | [dev/TODO-OBSERVABILITY.md](dev/TODO-OBSERVABILITY.md) | What observability still lacks |
| 14 | [dev/summaries/](dev/summaries/README.md) | Development summaries, newest last |
| 15 | [dev/IMAGE-BUILD-PLAN.md](dev/IMAGE-BUILD-PLAN.md) | Plan (not built): published Arch install images with limine, snapper and recovery at the console; Proxmox CI |
| 16 | [dev/SECURITY-PLANS.md](dev/SECURITY-PLANS.md) | Plan (not built): IDS/IPS (Suricata first) and other hardening ideas |
| 16a | [dev/FILE-INDEX.md](dev/FILE-INDEX.md), [dev/FILE-INDEX.xlsx](dev/FILE-INDEX.xlsx) | Every process dmzd runs and the files it reads, writes or owns, with mode, requirement and source line (generated by `python3 tools/gen-file-index.py` from `dev/file-index.data.json`; never edit by hand) |
| 17 | [dev/FUTURE-PLANS.md](dev/FUTURE-PLANS.md) | Ideas for later: wireless on dmzd devices; split-ha (the owner brings the manual configuration as evidence) |
| 17a | [dev/SPLIT-HA.md](dev/SPLIT-HA.md) | split-ha: two dedicated nodes each carrying its own VIP slice, each able to carry both (architecture; the initial LAN-side mode is built, [spec/split-ha.md](spec/split-ha.md)) |
| 17b | [dev/SPLIT-HA-ROUND1.md](dev/SPLIT-HA-ROUND1.md) | split-ha first field round: keepalive-dmzd elects the slices (Q-HA-49, Q-HA-51 D); the build steps and their proofs |
| 17b | [dev/ELECTOR-TORTURE.md](dev/ELECTOR-TORTURE.md) | How keepalive-dmzd (the native HA elector, R-ELECT) is tortured: the properties, the simulator (built), the lab, the rigs, the keepalived baseline, the catalogue of cases |
| 17c | [dev/ELECTOR-LAB.md](dev/ELECTOR-LAB.md) | The no-root failover lab: keepalived against keepalive-dmzd on real packets, the failover gaps and dual-holder times per failure mode, and the design questions it raised |
| 17c2 | [dev/KEEPALIVED-REVIEW.md](dev/KEEPALIVED-REVIEW.md) | keepalived 2.4.3's VRRP from its source, with citations: excluded addresses, IPv6 instances, timers, election, failures, notify; the parity checklist for keepalive-dmzd (Q-HA-50) |
| 17d | [dev/FAILOVER-WHITEPAPER.md](dev/FAILOVER-WHITEPAPER.md) | How a pair fails over and where the time goes: four takeovers on a field pair (election, wan0, dhcpcd, flows), the lab figures beside them, and what changes (report-96) |
| 17a | [dev/INDEXES.md](dev/INDEXES.md) | The generated indexes of decisions and requirements ([decision/INDEX.tsv](decision/INDEX.tsv), [spec/INDEX.tsv](spec/INDEX.tsv)), `make index`, the rig-coverage gaps |
| 17b | [dev/DECISION-AUDIT-2026-12-05.md](dev/DECISION-AUDIT-2026-12-05.md) | The decision audit of 2026-12-05: every decided record carried by the spec, superseded records archived, the code-citation pass |
| 18 | [dev/CLI-REVIEW.md](dev/CLI-REVIEW.md) | For review (Q-CLI-19): every command today, the proposed task-shaped CLI, ten scenarios before and after |

Defects: [../bug_reports/](../bug_reports/README.md). History that no longer describes the product: [old-docs/](old-docs/) (not a reference).

## CI and test guides

| # | Document | What it is for |
|---|---|---|
| 1 | [ci/CI.md](ci/CI.md) | **The CI pipeline**: what runs on every push |
| 2 | [ci/TESTING.md](ci/TESTING.md) | Test tiers, soak and torture |
| 3 | [../tests/vm/README.md](../tests/vm/README.md) | The local KVM bed: every takeover change is tried here before a rig |
| 4 | [ci/RIG-ACCESS.md](ci/RIG-ACCESS.md) | Dispatching and watching rig runs, Loki |
| 5 | [ci/RIG-NETWORK.md](ci/RIG-NETWORK.md) | The rigs: nodes, addresses, interfaces |
| 6 | [ci/testing-phases.md](ci/testing-phases.md) | The rig phase letters in plain words, with times |
| 7 | [ci/RIG-CAMPAIGN-2026-11.md](ci/RIG-CAMPAIGN-2026-11.md) | The rig campaign stages (and which are pre-authorized) |
| 8 | [ci/TEST-PLAN.md](ci/TEST-PLAN.md), [ci/RIG-TEST-PLAN.md](ci/RIG-TEST-PLAN.md) | The test plans |
| 9 | [ci/INTERMITTENT.md](ci/INTERMITTENT.md) | Rare failures treated as fixed until seen again |
| 10 | [ci/TEST-STREAMLINING-NOTES.md](ci/TEST-STREAMLINING-NOTES.md) | Watching long runs cheaply (the `chain.sh` pattern) |
| 11 | [ci/PERFORMANCE_TEST.md](ci/PERFORMANCE_TEST.md), [ci/perf-results/](ci/perf-results/), [ci/soak/](ci/soak/README.md) | The load test, its results, and the soak reports (release evidence) |
| 11a | [ci/PROXMOX-TUNING.md](ci/PROXMOX-TUNING.md) | The Proxmox and node-shape tuning campaign: host inventory (`tools/pve-inventory.sh`), per-CPU capture, the run matrix, the guides it ends in |
| 12 | [ci/RELEASING.md](ci/RELEASING.md) | Cutting a release |
| 13 | [ci/RELEASE-PIPELINE.md](ci/RELEASE-PIPELINE.md) | The four release tiers |
| 14 | [ci/signing/](ci/signing/README.md) | Package signing: the key model and the steps |
| 15 | [ci/FORGEJO-SETUP.md](ci/FORGEJO-SETUP.md) | Setting up the Forgejo server and runners |

## Where a new document goes

In one of the four folders, added to its table above at the right priority. A configuration example goes in [snippets/](snippets/README.md) with a row in its index (owner, 2026-12-03). A document that stops describing the current or next state moves to
[old-docs/](old-docs/).
