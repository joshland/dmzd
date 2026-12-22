# The *Sense core features: plan and state

The owner's request of 2026-12-18 ("I need to find a way to use the same core features of -sense"; "Most of this is mission critical"), and the
work it became. This file is the place to resume from: what is decided, what is built and proved, what is next, in order. Update it at each
milestone (the commit that changes the state changes this file).

## Decisions (all made; nothing open blocks this plan)

| Record | What it settles |
|---|---|
| [Q-RT-3](../decision/Q-RT-3.md) | Multi-WAN: single node first, proved on the KVM bed with two WANs, then one rig-sa block before any field use |
| [Q-NET-11](../decision/Q-NET-11.md) | `dmzctl ifconfig set/unset` writes a plain interface into node.yml (systemd-networkd), on any NIC; the firewall drops it until a rule names it |
| [Q-LINK-6](../decision/Q-LINK-6.md) | No `iftune`: `dmzctl ifconfig tune` and the `nic:` block are it |
| [Q-WEB-20](../decision/Q-WEB-20.md) | Point 3: D, a VPN namespace is a zone with its own rule list (M-C2) |
| [Q-FW-21](../decision/Q-FW-21.md) | The general rule model, A in four phases; GeoIP from DB-IP lite; floating out-rules not migrated first; a failed URL fetch keeps the last set and alerts |
| Pushes | Owner, 2026-12-19: one push per proved milestone, named in the conversation; ask when 3 remain (the count is in the assistant's push-budget note) |

## Milestones, in order

### M-A. Multi-WAN on one node (R-MWAN-1 to 9): built, bed-proved, rig block next

- Built: steps 1 to 6 (commits f2f07c26 to 09050f2a); `docs/spec/multiwan.md`; `docs/snippets/node-multiwan.yml`.
- Proved: local bed `tests/vm/flow.py V30`, 18/18 (failover 1.1 s on carrier loss, 7.0 s silent, failback after `up_after`); netns tier.
- Next: **the rig-sa block** (R-MWAN-9 gap). The rig (owner, 2026-12-19; docs/ci/RIG-NETWORK.md):
  - `rig-sa-isp2` (10.77.9.175, runner label `rig-sa-isp2`) is the second ISP. Its `ens19` sits on an isolated bridge shared only with `ens21`
    on rig-sa-a and rig-sa-b. The block puts `100.64.78.1/24` on isp2's ens19 with a one-address DHCP (`100.64.78.10`) and removes it at the end.
  - sa-a runs single-node (no HA) with `wan` on ens18 (sa-isp's lease, as phase W) and an uplink on ens21.
  - Story as V30: a LAN client's flow and the box's own flow on the WAN; isp2 cuts its link (carrier) and the pick moves; isp2 silent with the
    carrier up and the pick moves; failback after `up_after`; AL-MWAN alerts; the journal line; the pick rewritten after a ruleset reload.
  - Needs: isp2 in `tests/rig/sa/network.json`, the inventory workflow, the block's workflow job; one push (the multi-WAN milestone).
- Closed 2026-12-19: uplinks in the R-NET-10 tuning list and the `dmzctl ifconfig` roles; `wan_ip` / `firewall.nat` `address` on an uplink's
  address (5c0f8330, 184f499f).
- Remaining gaps after the rig: a test for `publish[].wan_ip` on an uplink; the hash pick on a kernel with `nft_hash`; sticky and inbound-on-uplink on the bed. Multi-WAN on an HA pair is not
  specified yet (the ens21 bridge reaches sa-b for it).

### M-B. `dmzctl ifconfig set/unset` (Q-NET-11 A): built (184f499f), bed-proved (V31 10/10), push with M-A

- Built: R-NET-17 (`interfaces` in node.yml: validation, `10-dmz-if-<name>.link/.network`, an expected NIC), R-FW-51 (closed; the hold's
  `hold_ssh: lan` rule leaves it out), R-CLI-117 (`dmzctl ifconfig set DEVICE CIDR... [--route NET,VIA]`, `unset DEVICE`; `ifconfig show`
  lists uplinks and plain interfaces). Snippet `docs/snippets/node-interfaces.yml`.
- Proved: local bed `tests/vm/flow.py V31`, 10/10 (set, apply, confirm; address and route on eth2; dmzd's files; ROLE `interface`; no accept
  rule names it or admits it by exclusion; the box's own ping out answered; unset removes files and address). Pushed with the multi-WAN rig evidence.
- Rig gap at 2026-12-19: rig-sa-isp2's ens19 still carried 10.77.9.176/24 from `10-rig-ens19.network` after it moved to the isolated bridge;
  the owner was asked to remove it before the first MW dispatch (inventory run 1877: isp2's gateway ping failed).

### M-C. The rule model, phase 1 (Q-FW-21): aliases, filter rules, presets in one list, migration of filter rules

- Spec: firewall.md (the rule model, the chain order fixed / user / presets / default, presets marked by origin), config.md (`firewall.aliases`,
  `firewall.rules`, `firewall.groups`), migrate.md (filter rules in position; a field without an exact meaning gives `enabled: false` with
  the reason, R-MIG-4), the API contract (rules and aliases by id).
- Build: the typed model and validation; aliases as nft named sets; rules rendered after the fixed rules and before the presets, per interface;
  a counter per rule id; `explain` names the rule and its origin; `dmzctl fw rules` lists one table per interface; `dmzctl fw preset expand`.
- A document without `rules` renders byte-for-byte as today: the goldens do not change (a test says so).
- Proof: unit and golden tests, the netns tier for first-match order, a bed scenario, then a rig block. One push.

Status 2026-12-20, evening (pushed to 855cdb67 unless marked local):

| Piece | State | Commit |
|---|---|---|
| Spec R-FW-52 to R-FW-60 (firewall.md section 15) | written | 37e2e078 |
| Model, validation, aliases as named sets, rules rendered, a counter each, the lock-out guard (R-FW-52 to R-FW-56) | built; goldens unchanged | 067d25f8 |
| First match and the guard on a real kernel | netns test passes | fa02e8cd |
| `dmzctl fw rules` (R-FW-57) | built, `--json` with hits; the API serves the same lists (31245c3e); the web Zones tab lists them by interface and edits a user rule by id (from `ui-next`, issue dmzd#8) | 83e77650, 7f9abade |
| Migration of *Sense filter rules (R-FW-59) | built; `migrate check` compares rules by id, aliases and groups by name; a gateway.yml without `firewall.rules` keeps them BY HAND (3a18ae85) | c8da3f12, 83b6b26c |
| `dmzctl fw preset expand` (R-FW-58) | built for `local_ports` and the `dns` of `lan_to_local` only; the rest refused with the reason (other components read them); `POST /v1/firewall/expand` gives it to the page as a review (c43190aa); gap: the page's button | 4bf8c90f, c43190aa |
| API by id (R-FW-60, contracts/firewall-rules-api.md) | built; the web table edits by id | 1f110eeb |
| `explain` naming the rule | dropped from phase 1: dmzd has no firewall-wide flow explainer (only `vpn explain`); one would be a new requirement, raised with a decision when wanted | |
| Bed scenario V32 (a block rule on a LAN client's flow, the hit count, the lock-out guard, the rollback window) | 12/12 on the local bed | fc1c89f8 |
| Rig block (MWR in phase MW: a block rule on the LAN client, its hits, the rule taken out) | passed whole in run 1887 (sa-a) | 1e5086d0 |

M-C is built and proved on the bed and the rig; what is left is the page's expand button (the UI developer). Next: M-C2.

### M-C2. VPN zones (Q-WEB-20 point 3, D; R-FW-61, planned)

Each VPN namespace is a zone named after it; its rules render in the main ruleset on `vh-<ns>`; its policy shows as preset rows; `vpn explain`
names both layers. After M-C's web table; the page shows tunnel policies read only until then.

Status 2026-12-20 (local): step 1 built. A rule names a namespace as its interface and in `from`/`to`; it renders on `vh-<ns>` before the VPN
jumps (which became the zone's presets: R-FW-23 item 5a, R-FW-55) behind a drop of the sources outside the zone; `fw rules`, the API and the page
get a `vpn` list per namespace with the policies as preset rows. TestFirewall_RFW61_VPNZone (`nft -c`). Goldens unchanged (no golden has a rule).
`vpn explain` names the zone rule that decides before the policy (TestExplain_RFW61_ZoneRuleFirst). Next: a netns test (a rule on a tunnel's flow before its policy, the spoof drop); the page's rows (the UI
developer: the lists already carry kind `vpn`); a rig block on the VPN phase.

### M-D. Phase 2: port-forward extensions (source, ranges, reflection), 1:1 (`binat`), NPTv6

### M-E. Phase 3: schedules (nft meta day/hour), URL tables (fetch, refresh, keep the last set on failure, alert), GeoIP (DB-IP lite; DEPS.md row)

### M-F. Phase 4: per-rule gateways (`gateway:` naming a multi-WAN member or a tier)

## How to resume

Read this file, then the newest docs/dev/summaries file, then `git log --oneline origin/master..master` (local commits not pushed). Check
`python3 tools/gen-index.py --audit` and `docs/spec/INDEX.tsv` for the R-MWAN, R-FW and R-CFG rows named above.
