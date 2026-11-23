# Overlay, API and schema v2: implementation plan

Owner direction 2026-10-30 (docs/dev/PLAN.md "Direction change"): fix forward. Specs: docs/spec/api.md, docs/spec/overlay.md; Q-FEAT-4 (overlay), Q-MIG-1 (superseded: nothing is migrated).
Where this plan departs from the formula's contract, the row goes in docs/dev/DEVIATIONS.md in the same commit.

The requirements that came out of S1 and S2 are in [../spec/overlay.md](../../spec/overlay.md) (R-OVL) and [../spec/api.md](../../spec/api.md) (R-API); this page is the staging and the reasoning.

## Staging (the default; change it if the owner says otherwise)

Schema v2 in full (interfaces, zones, a policy matrix over zones) rewrites every renderer's input. Doing it first would stall the overlay and the API. So:

1. **v2 is introduced additively.** `schema_version: 2` selects the v2 JSON Schema. v2 starts as v1's shape plus new sections (`admin` overlay, `api`), keyed by name
   rather than list position where new. v1 files still load (no migration tool is written; v1 is simply the old dialect while it exists).
2. **The restructure (interfaces, zones, firewall matrix) is the last v2 step**, done renderer by renderer once the API and providers exist, so the Terraform
   provider and WebUI are generated from the final schema, not rewritten.

## Steps

### S1. Admin overlay (Q-FEAT-4) — core done in 1.4.0 (validate, model, render, hold and main ruleset, key generation); open: pairing commands (`dmzctl admin`), rig phase
- Config: `admin: {overlay: {enabled, ula_prefix (default: generated /64, stored), paths: [ha, lan], port}}` in v2.
- Render: one WireGuard interface per path (`wgadm-ha`, `wgadm-lan`), keys in `/etc/dmz/` (mode 0600, never rolled back, Q-APPLY-2), addresses from the pair's ULA /64.
- Firewall: the overlay port is in the hold ruleset and cannot be filtered by user rules (like the management device, Q-APPLY-6).
- Pairing: one node issues a request, the other approves, in the existing enrolment format (08 R-ENR); keys are exchanged once.
- HA signals (VRRP, conntrackd, heartbeat, lease) stay native.
- Tests: golden renders (new example), apply engine recorded commands, a unit test for the ULA derivation, a rig phase later (tests are post-packaging).

### S2. The API — slice 1 done in 1.5.0 (`dmzd serve` on a root-only unix socket: validate, plan, apply, confirm, rollback, status, OpenAPI; `internal/api`). Done in 1.5.1: bearer tokens with scopes (`dmzd token create|list|revoke`; hashes only on disk), the TLS network listener (`--listen IP:PORT`, wildcard refused, self-signed certificate made when missing), the audit log (plans, applies, confirms, rollbacks, and refused calls). S2b done in 1.6.0: HA config sync of the shared sections (`/v1/sync/*`, `admin.peer.api_*`, certificate pinned by SHA-256). The nodes keep their own addresses, MACs and roles; only firewall, vpn, dns, monitor and performance travel. Q-HA-11: the sync also carries the shared keys of each `lan[]` zone (dhcp, domain, dns, to_local, to_wan, ipv6.ra; matched by zone name, node-own keys stay; `internal/api/zones.go`, `CompareZones`), shows the per-zone diff, and doctor (AL-HA-14) and `dmzctl validate --peer` refuse a mismatch. Open: pushing per-node settings that must agree (`ha.vrid`, the HA secret, `ha.wan.mac`), WireGuard tunnel key sync (Q-HA-3), a node proxy, `dmzctl` as a client, config get/put history
- Unix socket (root) first; network listener off by default, binds the management address or the overlay only; tokens with scopes `read plan apply admin`; audit log.
- Endpoints: config (get, put, validate), plan (diff, hash), apply, confirm, rollback, status per module, HA, nodes (a node path proxies to the peer over the overlay).
- OpenAPI is the source of truth; `dmzctl` becomes a client of it (the existing local commands keep working through the socket).
- Tests: handler tests with an in-memory engine; golden OpenAPI document.

### S3. LAN IPv6 by prefix delegation (Q-FEAT-3) — 1.7.0: `ipv6_pd:` (v2) asks the provider for a prefix (hint 48 to 63, default 56) on the WAN through networkd DHCPv6 and gives each listed LAN zone a /64 (`subnet_id`), announced by networkd's own router advertisements; dnsdist accepts the zone's clients. Open: HA (refused: the PD is bound to one node's DUID, 11.13), `nat66` fallback when the provider gives no PD, `dmzctl ipv6 probe`, renumbering per RFC 9096 (firewall pinholes need a fixed prefix), a rig test.
### S4. IP ranges and port ranges — 1.8.0: `firewall.port_forwards[].port` takes `'low-high'` (the same ports on the LAN side, so `to_port` stays out; overlaps are refused); VPN policy `to`/`from` and `firewall.snat[].from` take `a.b.c.d-e.f.g.h`, expanded to the minimal CIDR list in place so the renderers, the policy compiler and `vpn explain` see only CIDRs. Ports in policy rules and pinholes already took ranges. Open: ranges in `remote_prefixes`, DHCP reservations and DNS overrides (nothing to range there), IPv6 ranges, a port range mapped to a different LAN range (nft cannot offset a range).
### S5. Terraform provider and WebUI — 1.9.0: the WebUI is one embedded page at `/ui/` (validate, plan review with per-file diffs, apply with the rollback window, confirm, rollback, pair sync; no build step, CSP, the token kept in sessionStorage). The provider is the nested module `terraform/` (`make check-provider`): `dmz_config` manages the whole document (plan-time validation, apply with the plan hash, health check, confirm, drift on read) and `dmz_status`. Open: per-object resources and a generated provider (after the schema v2 restructure gives the API per-object endpoints), registry publishing, a Terraform acceptance test against a rig box, UI forms for the structured sections.
### S6. Observability: Prometheus exporter in dmzd, Grafana dashboards, Alertmanager rules and setup (docs/admin/OBSERVABILITY.md).
### S7. Packaging and OS preparation (PLAN "Distribution: OS preparation"), then S8 tests and intense feature testing.

## First commit of S1
Decide the exact v2 `admin` keys, add them to a v2 schema file (`internal/config/schema_v2.json`), the model types, validation errors, and a render for
`wgadm-*` with a golden example. Then the apply side.
