# Observability: what is missing (to finish next week)

Owner, 2026-10-30: the HA guard is **super important**; the alert work is finished next week. What is built is in [OBSERVABILITY.md](../admin/OBSERVABILITY.md) (1.10.0). This is the rest, in priority order.

## 1. HA guard metrics and alerts (first; the core is built, R-ALERT-8, 1.40.14: the status file's metrics, AL-HA-21, -22, -23 and the guard's alarms; what is left is below)

The guard (`dmz-ha-guard`, `internal/haguardd`, spec 11.4 to 11.10) writes its status as JSON (`/run/dmz/ha.guard`, `GuardCall` on `/run/dmz/ha-guard.sock`, spec 11.10.3). None of it is exported yet.

Metrics to add:
- `dmz_ha_guard_phase{phase}` for `listen wait_primary wait_witness link_down sync ready takeback yield` (1 for the current one) and `dmz_ha_guard_up`
- `dmz_ha_guard_mode`, `dmz_ha_guard_delay_seconds` and `_delay_base_seconds` (backoff), `dmz_ha_guard_takebacks_total`, `dmz_ha_guard_takeback_failed_total` (`tb_failed`)
- `dmz_ha_guard_stale` (the running guard differs from gateway.yml, the STALE line of R-SW-22)
- `dmz_ha_guard_peer_up{path}`, `dmz_ha_guard_peer_last_seen_seconds{path}` (the HA link and the LAN heartbeats), sync-channel errors and signature failures
- `dmz_ha_wan_holder` (this node holds the shared WAN: 1/0), the shared WAN MAC and lease age, `dmz_ha_lease_seconds_left` (when the single-IP lease exists)
- `dmz_ha_fence_total` (`ha.fence` counted, R-SW-23), `dmz_ha_forced_takeover` (R-SW-33), `dmz_ha_vrrp_transitions_total`
- the HA named counters: `ha_leak`, `wan_mcast`, `tb_failed` as dedicated metrics, not only through `dmz_nft_counter_*`
- conntrackd sync: cache entries, internal and external, last error (`conntrackd -s`), and the standby's Kea HA state (`status-get`)
- the peer's view: each node's alert list and key facts over the HA channel (A-6), so either node's `/metrics` shows the pair (`dmz_peer_*`)

Alerts to add (ids for the catalogue in ALERT-CATALOGUE.md): AL-HA-1 (peer silent on one path), AL-HA-2 (both paths), AL-HA-3 (fenced), AL-HA-4 (WAN kept under R-SW-28), AL-HA-5 (two active nodes: a defect), AL-HA-7
(`wan_mcast`), AL-HA-8 (STALE), AL-HA-9 (takeback failed, backoff), AL-HA-10 (VRRP flapping, conntrackd sync failing), AL-HA-11 (a tunnel key or secret differs between the nodes; needs the sync
digests), AL-HA-12 (forced takeover, until acknowledged), AL-HA-13 (a witness without a successful `alerts test`). AL-HA-20 (FAULT), AL-HA-6 are built.

## 2. Other missing metrics

- WireGuard tunnels inside VPN namespaces (`ip netns exec <ns> wg show all dump`), per tunnel and peer, with the peer's name from the config instead of the key prefix
- the admin overlay: per path handshake age, bytes, and whether the peer API answers (config sync health: `/v1/sync/status`, `dmz_sync_in_sync`)
- DHCP (Kea): pool size and leases in use per zone, hot-standby state, lease-file errors; DNS (dnsdist and Knot Resolver): queries, answers by rcode, cache hit ratio, upstream failures, DNSSEC bogus
- the firewall: per-zone and per-rule counters (the `rule_counters` option), drops by reason (the NFLOG groups), flowtable entries, meters hitting their limit
- BIRD: (internal BGP sessions, routes imported, exported and filtered, and AL-RTG-1 are built, R-RTG-10;) (OSPF neighbours and chrony are built too, R-ALERT-8;) the BGP session uptime and last error; IPv6: delegated prefix and its lifetime (prefix delegation), RA sent
- the WAN: address present, gateway reachable (ARP/ping), link speed and duplex, DHCP lease time left; ACME certificate expiry once ACME exists
- the API itself: requests by path and status, token use, audit-log write errors, applies by outcome and duration, rollbacks, plan hash refusals
- node health: the engine's drift check against the rendered state (desired against observed), time since the last apply and the last confirm

## 3. Alert engine work

- the rest of the catalogue: witness (AL-WIT-*), WAN (AL-WAN-2 and -3: no address, gateway not answering), IPv6, routing, DHCP pool nearly full, DNS, certificate expiry
- flapping (A-5): more than 3 fire/resolve cycles in 10 minutes become one `flapping` alert
- persistence: alert state and acknowledgements survive a restart (a defect must not disappear because dmzd restarted)
- the diagnostics bundle of a defect (H-1: state JSON, nft ruleset and counters, the journal tail, the plan in force, `/var/lib/dmz/diag/`), the safe-state action of a defect, and "a rig run fails on any defect alert"
- delivery from dmzd itself (D-2): signed webhook and e-mail through a relay, queued on disk and retried, `dmzctl alerts channel add`, `dmzctl alerts test`; the standby hands its pushes to the active node over the HA channel; D-4 (a witness without a push channel warns loudly)
- `dmzctl alerts [--all] [ack]` with the exit codes 0, 1, 2, the journal entry per state change (`ALERT_ID`, `ALERT_STATE`, `ALERT_SEVERITY`), the alerts in the WebUI front page
- the structured log events with their `hint` catalogue, and the alert runbook written
- add the ids that are new (AL-SVC-1, AL-CT-1, AL-HA-20, AL-APPLY-1) to docs/admin/ALERT-CATALOGUE.md (done)
