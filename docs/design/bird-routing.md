# BIRD and internal routing: design notes

Status: **design notes; implementation is deferred** (owner, 2026-11-06: proceed with everything except the BIRD/routing-protocol implementation). What exists
is the S3 first cut from docs/design/routing-nat-v2.md (`routing:` section, `internal/render/routing.go`, `internal/validate/routing.go`,
`dmz-routing.conf`) and the older WAN/VPN BGP renderer (`internal/render/bird.go`, R-BIRD-*). Nothing has run against a real BIRD or on a rig.

## What exists

- `bird:` (WAN/BGP over VPN tunnels): `/etc/bird/dmz-vpn.conf`, one `protocol bgp dmz_<peer>` per peer, HA-gated by `bird-gate.sh` (disabled on the VRRP backup).
- `routing:` (internal routing): `/etc/bird/dmz-routing.conf` with typed filters (`dmz_rtg_<name>`), a static protocol exporting the `routes:`, and OSPF v2/v3
  areas and interfaces. The operator owns the main `bird.conf` and includes both files; `dmz-example.conf` is a starting point.
- Apply: `bird -p -c %s` validates, `reload bird` follows. dmzd never stops bird.

## Known gaps (to resolve before the implementation is called done)

| # | Gap | Notes |
|---|---|---|
| B1 | Never run against BIRD | bird is not in the dev environment. First step: install bird in CI (or a container) and run `bird -p` on every rendered routing file; golden plus syntax check. |
| B2 | Static route `metric` not rendered | networkd gets it; BIRD's `route ... via ...` takes no metric. Options: `preference`, or `krt_metric` in an export filter, or document that BIRD routes ignore it. |
| B3 | OSPF md5 key file format | The renderer `include`s the key file, which must hold BIRD's `password "..." { id N; algorithm hmac sha256; }` block. Decide: dmzd generates the block from a plain secret file (so `dmzctl secret generate --kind ospf` writes it), or the file stays operator-written. |
| B4 | HA plus OSPF is refused (R-RTG-3) | Needs a design for who speaks OSPF on a pair: both nodes with the VIP as router id? only the master (like the `dmz_*` gating)? A rig run decides. Keep the refusal until then. |
| B5 | `passive` renders `stub yes` | BIRD has no passive option; verify the semantics (stub interface announces the network but forms no adjacency) match what users mean. |
| B6 | Route filtering depth | Today: match prefix (+or_longer), source, set preference and ospf_metric, accept/reject, per-filter default. Missing: community and AS-path matching (BGP), prefix length ranges, `bgp_path` for the WAN BGP, and a test harness that evaluates filters (`birdc eval` or `bird -p` plus a table). |
| B7 | BGP on the WAN/VPN side uses the same filter language? | Today `dmz_in_*` and `dmz_out_lan` are generated, not user-typed. Decide whether `routing.filters` may be referenced from `bird.peers`. |
| B8 | Router id | Taken from the `bird` section when both exist (validated equal); on an HA pair the id must not be the VIP. Document and validate. |
| B9 | BFD, graceful restart, ECMP | Not designed. BFD is the usual companion of OSPF on a firewall pair; graceful restart matters for the reload path. |
| B10 | Status and alerts | `dmzctl routing status` exists (R-RTG-4); no alert for a lost neighbour yet (monitor module). |
| B11 | Redistribution safety | A bad export filter can leak the WAN default or the VPN prefixes into OSPF. Add default-deny export, a lint that warns on `accept` without a match, and a plan-time diff of what would be exported. |
| B12 | Remote subnets as zones | Future wish: a route-reached network as a first-class zone (firewall rules, DNS, DHCP relay). Depends on B4 and the alias work. |

## Order when the implementation resumes

B1 (CI bird, syntax check of all goldens) first, because every other item needs a real parser. Then B3 and B2 (small), B8, B5, B11, B6, B10, then B4 with a
rig run (needs the owner's go-ahead), then B9 and B7.

## Rules that stay

- Rendered from typed models; keys are files at mode 0600, never inline; filter names are unique and a referenced filter must exist.
- No requirement ids beyond R-RTG-1..4 until the open items above are decided; new ones are added to docs/design/routing-nat-v2.md as they are written.
