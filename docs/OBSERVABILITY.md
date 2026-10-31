# Observability: metrics, alerts, dashboards

dmzd exports Prometheus metrics, runs its own alert engine (PLATFORM-ALERTING) and ships the Prometheus, Alertmanager and Grafana setup in `contrib/observability/`.

## Metrics: `GET /metrics`

Served by `dmzd serve` on the unix socket and on the network listener (token scope `read`; Prometheus sends the token as a bearer token). No client library: the exporter writes the
text format itself (`internal/metrics`). Metrics that cannot be read on a node are left out; the others are not affected.

| Metric | Labels | Meaning |
|---|---|---|
| `dmz_up`, `dmz_build_info` | `version` | dmzd runs; its version |
| `dmz_link_present`, `dmz_link_carrier` | `iface` | the configured interface exists; has carrier |
| `dmz_link_{rx,tx}_{bytes,errors,dropped}_total` | `iface` | interface counters |
| `dmz_conntrack_entries`, `dmz_conntrack_max` | | connection table use and size |
| `dmz_ha_state` | `state` | 1 for this node's VRRP state (MASTER, BACKUP, FAULT) |
| `dmz_service_active` | `unit` | a unit the plan starts is active |
| `dmz_nft_counter_{packets,bytes}_total` | `table`, `name` | the named nftables counters (`ha_leak`, ...) |
| `dmz_wg_peer_*` | `iface`, `peer` | latest handshake (unix time), bytes in and out; `peer` is the first 8 characters of the public key |
| `dmz_apply_pending`, `dmz_apply_pending_seconds_left` | | an apply waits for its confirm |
| `dmz_alert_firing` | `id`, `severity`, `subject` | dmzd's own alerts, 1 while firing, 0 once resolved |

Not yet exported: WireGuard tunnels inside VPN namespaces (they need `ip netns exec`), DHCP lease counts, dnsdist and Knot Resolver statistics, the HA guard's status JSON, per-zone flow counters.

## Alerts: `GET /v1/alerts`, `POST /v1/alerts/ack`

The engine evaluates every 10 s and on every scrape. A problem fires after its condition has held for its `for` time and resolves after it has been clear as long. A defect fires at once and stays until acknowledged.

| Id | Class | Severity | Condition | for |
|---|---|---|---|---|
| AL-SVC-1 | problem | critical | a managed service is not active | 10 s |
| AL-WAN-1 | problem | critical | the WAN interface has no carrier or is gone | 5 s |
| AL-CT-1 | problem | warning | the connection table is over 80 % full | 60 s |
| AL-HA-6 | defect | critical | the `ha_leak` counter rose (HA signalling tried to leave on the WAN, R-SW-2) | 0 |
| AL-HA-20 | problem | critical | this node is in VRRP state FAULT | 5 s |
| AL-APPLY-1 | problem | warning | an unconfirmed apply rolls back within a minute | 0 |

AL-SVC-1, AL-CT-1, AL-HA-20 and AL-APPLY-1 are new ids; add them to the catalogue in PLATFORM-ALERTING section 5. Not built yet: the witness and lease alerts (the lease is not built), flapping detection (A-5), push channels
(webhook and mail, D-2; Alertmanager covers them meanwhile), the diagnostics bundle of a defect (H-1), persistence of alert state across a restart, and the alerts of the peer over the HA channel (A-6).

## Prometheus, Alertmanager, Grafana

- `contrib/observability/prometheus/dmzd.yml`: the scrape job (one target per node, token from a file, the self-signed certificate as the CA).
- `contrib/observability/prometheus/dmzd.rules.yml`: forwards `dmz_alert_firing` (so new dmzd alerts need no rule change) and adds what dmzd cannot see about itself: the API is down, no master, two masters, HA flapping, connection table, interface errors, stale WireGuard peers.
- `contrib/observability/alertmanager/alertmanager.yml`: critical alerts go to mail and a webhook (ntfy, Gotify, Matrix), warnings to mail, info nowhere; a down node silences its own warnings.
- `contrib/observability/grafana/dmzd-overview.json` and `provisioning.yml`: one dashboard with alerts, HA state, throughput, errors, connection table, carrier, services, WireGuard.

A test (`internal/metrics/contrib_test.go`) parses every file and checks that each `dmz_` metric they name is one the exporter writes. The packaging step installs these files (docs/PLAN.md, distribution).

## What is missing

See [TODO-OBSERVABILITY.md](TODO-OBSERVABILITY.md): the HA guard metrics and alerts first (owner: super important), then the other metrics and the rest of the alert work.
