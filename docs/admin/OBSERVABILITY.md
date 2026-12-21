# Observability: metrics, alerts, dashboards

dmzd exports Prometheus metrics, runs its own alert engine (R-ALERT, [ALERT-CATALOGUE.md](ALERT-CATALOGUE.md)) and ships the Prometheus, Alertmanager and Grafana setup in `contrib/observability/`.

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
| `dmz_ha_held` | | 1 while `dmzctl ha hold on` keeps every shared address of this node offline (R-HA-59); no sample without the file |
| `dmz_service_active` | `unit` | a unit the plan starts is active |
| `dmz_unit_cpu_user_seconds_total`, `dmz_unit_cpu_system_seconds_total` | `unit` | CPU time of the unit's processes, user and kernel (its cgroup; R-API-16) |
| `dmz_unit_memory_bytes`, `dmz_unit_memory_peak_bytes`, `dmz_unit_swap_bytes` | `unit` | the unit's memory now (page cache included), its peak since it started, its swap |
| `dmz_unit_oom_kills_total` | `unit` | processes of the unit the kernel killed for lack of memory |
| `dmz_unit_tasks` | `unit` | processes and threads in the unit |
| `dmz_unit_io_read_bytes_total`, `dmz_unit_io_write_bytes_total` | `unit` | block IO of the unit |
| `dmz_unit_pressure_waiting_seconds_total` | `unit`, `resource` | time some of the unit's tasks waited for cpu, memory or io (cgroup PSI) |
| `dmz_unit_restarts_total` | `unit` | systemd restarts of the unit (NRestarts) |
| `dmz_dir_bytes`, `dmz_dir_files` | `path` | size and file count of /var/lib/dmz, /var/log/dmz, /etc/dmz, /var/log/journal, /var/cache/pacman/pkg (every 5 minutes) |
| `dmz_nft_counter_{packets,bytes}_total` | `table`, `name` | the named nftables counters (`ha_leak`, ...) |
| `dmz_wg_peer_*` | `iface`, `peer`, `namespace` | latest handshake (unix time), bytes in and out; `peer` is the first 8 characters of the public key; `namespace` is set for a tunnel inside a VPN namespace |
| `dmz_vpn_tunnel_up`, `_bytes_total{direction}`, `_sa_age_seconds`, `_rekeys_total`, `_rtt_seconds` | `tunnel`, `kind`, `peer`, `namespace` | the same peers in the family shared with IPsec later (R-IPSEC-17): up (a handshake within 180 s), bytes, session age, rekeys seen, the round trip of a probe to a peer with a single tunnel address |
| `dmz_vpn_tunnel_packets_total{direction}` | `tunnel`, `kind`, `namespace` | packets through the tunnel interface (per interface, not per peer) |
| `dmz_apply_pending`, `dmz_apply_pending_seconds_left` | | an apply waits for its confirm |
| `dmz_alert_firing` | `id`, `severity`, `subject` | dmzd's own alerts, 1 while firing, 0 once resolved |
| `dmz_boot_seconds` | `stage` | the current boot's stages, from the boot check (R-ALERT-9): `kernel`, `userspace`, `pre_networkd`, `online_after_networkd`, `total`; absent until the check has run, about 30 s after the boot finished |
| `dmz_boot_finding` | `id` | 1 for each boot alert (AL-BOOT-1 to 7) the current boot raised, 0 for the others |
| `dmz_bgp_session_up` | `neighbor` | the BGP session is Established (only with `routing.bgp`, R-RTG-10) |
| `dmz_bgp_neighbor_info` | `neighbor`, `address`, `asn` | the neighbor's address and AS (always 1) |
| `dmz_bgp_routes_imported`, `dmz_bgp_routes_exported`, `dmz_bgp_routes_preferred` | `neighbor` | routes imported (after the filter), exported, and best |
| `dmz_bgp_import_filtered_total` | `neighbor` | routes the import filter refused |
| `dmz_bgp_birdc_ok` | | BIRD answered (0: the BGP metrics are missing because birdc failed) |
| `dmz_ha_guard_up`, `dmz_ha_guard_status_age_seconds`, `dmz_ha_guard_phase{phase}`, `dmz_ha_guard_ready`, `dmz_ha_guard_hold` | | the HA guard runs (its status file is fresh), which phase it is in, ready to take over, held in FAULT (R-ALERT-8; only on an HA node) |
| `dmz_ha_guard_takebacks`, `_takeback_failed`, `_takeback_blocked`, `_delay_seconds` | | the takeback counters and the backoff |
| `dmz_ha_wan_present`, `dmz_ha_wan_holder`, `dmz_ha_lease_seconds_left` | `holder` | the shared WAN: present here, who holds it, the lease |
| `dmz_uplink_target_up`, `_rtt_seconds` | `target`, `kind` | with `wan.monitor` on: a target answered its last ping, and the round trip (R-ALERT-14, AL-WAN-4) |
| `dmz_uplink_up`, `_active`, `_rtt_seconds`; `dmz_uplink_switches_total` | `uplink`, `tier` | with `uplinks` (multi-WAN): a member answers its check, new connections leave by it, its last round trip; how often the selector changed the active set (R-MWAN-8, AL-MWAN-1, AL-MWAN-2) |
| `dmz_ha_guard_path_up`, `_path_drops`, `_path_last_seen_seconds` | `interface` | the link-local heartbeat paths |
| `dmz_lldp_link_enabled`, `dmz_lldp_up`, `dmz_lldp_neighbor` | `interface`; `interface`, `chassis`, `port`, `system` | only with `lldp` enabled on a link (R-LINK-14, R-LINK-16): the links networkd receives LLDP on (1), whether `networkctl lldp` answered (0: no neighbour is read as gone), and 1 per neighbour heard. A lost or moved neighbour is a series that ends: `absent(dmz_lldp_neighbor{interface="wan0"})`, `changes(...)`; AL-LINK-2 notes a link with a carrier and none |
| `dmz_dhcp_to_vip_sender` | `kind` (relay, client), `sender` | 1 per host that sent DHCP by unicast to a LAN VIP in the last hour (R-DHCP-15, AL-DHCP-1); the counts are `dmz_nft_counter_packets_total{name="dhcp_relay_to_vip"}` and `{name="dhcp_client_to_vip"}` |
| `dmz_nft_counter_packets_total{name="nat_leak"}`, `_bytes_total` | `name` | packets the `nat_guard` chain dropped because they still had a LAN source after NAT on their way out of the WAN (R-NAT-8): a conntrack entry without NAT. Any rise raises AL-NAT-1 and makes the daemon delete such entries (R-NAT-9, journal tag `dmz-nat`); it starts from zero at every ruleset load |
| `dmz_ha_path_flapping`, `_damped`, `_penalty` | `path`, `class` | the flap damping (R-HA-25); `_damped` is 1 while the path is up but damping holds it not-up for decisions, 0 when it is trusted or down (report-85) |
| `dmz_ha_rolerate_changes`, `dmz_ha_rolerate_tripped`, `dmz_ha_guard_alarm{id,subject}`, `dmz_ha_peer_clock_offset_seconds` | | the role-change limiter, the guard's alarms, the peer's clock |
| `dmz_chrony_up`, `_synchronised`, `_stratum`, `_offset_seconds`, `_root_delay_seconds`, `_sources`, `_sources_reachable` | | chronyd (only with a time section) |
| `dmz_ospf_interfaces`, `_birdc_ok`, `_neighbors`, `_neighbors_full`, `dmz_ospf_neighbor_full` | `router_id`, `interface` | OSPF (only with `routing.ospf`) |
| `dmz_expiry_pending`, `dmz_expiry_seconds_left` | `switch`, `name` | runtime switches with a pending expiry (R-CLI-38) and the seconds until they revert (negative: overdue) |
| `dmz_api_cert_pair_ca`, `dmz_api_cert_seconds_left`, `dmz_pair_ca_seconds_left` | | only on a node with the pair CA (R-API-20): 1 when the API certificate is the CA's, the seconds until it and the CA end (AL-API-1) |

### Scraping a node, step by step

Prometheus pulls; dmzd does not push (no remote_write, no Pushgateway). Per node:

1. **Open the network listener** on a LAN address of the box (schema 2; a WAN address, a VIP and a wildcard are refused, R-API-8, R-API-14):

       api:
         listen: 192.168.1.1:8443

   then `sudo dmzctl apply --check`, `apply`, `confirm` as usual ([FIELD-OPERATIONS.md](FIELD-OPERATIONS.md) section 0). dmzd opens the listener
   by itself within 5 s (no restart) and the firewall admits the port on that LAN only. A management or overlay address is not a LAN address:
   for one of those, use an override (`sudo systemctl edit dmzd`, `ExecStart=` then `ExecStart=/usr/bin/dmzd serve --listen ADDR`); `--listen`
   wins over `api.listen`.
2. **Other LAN addresses** reach the port only through `api` in `firewall.lan_to_local` (or a zone's `to_local`), which opens tcp 8443 on the LAN
   interfaces only.
3. **A read token and the certificate:** `sudo dmzd token create prometheus read > prometheus.token`. The token is the one line on stdout
   (the line after it, `token … created; the secret above is shown once`, goes to stderr and is not part of it). Put that file on the
   Prometheus host as `/etc/prometheus/dmzd.token` (mode 0600, owned by prometheus). `/etc/dmz/api.crt` is made by `dmzd serve` the first time
   the listener opens (step 1): no listener, no certificate. Copy it (self-signed) to `/etc/prometheus/dmzd-api.crt`, which pins it; it is
   issued for the name `dmzd` and the listen address, hence `server_name: dmzd` in the scrape job.
4. **The scrape job:** `/usr/share/dmzd/observability/prometheus/dmzd.yml` (below); one target per node, so a pair is two targets, each on the
   node's own address (not a VIP, or you see only the master).
5. **Check** from the Prometheus host:

       curl --cacert dmzd-api.crt --resolve dmzd:8443:192.168.1.1 -H "Authorization: Bearer $(cat dmzd.token)" https://dmzd:8443/metrics | head

   On the box itself, without a listener: `sudo curl -s --unix-socket /run/dmz/dmzd.sock http://x/metrics | head`.

### Scraping a pair (the pair CA)

An HA pair has a **pair CA** (R-API-18 to R-API-22, Q-SEC-6): one certificate authority that issues both nodes' API certificates, each for the
node's own key. Prometheus trusts the one CA file for both nodes, and a renewed certificate (dmzd renews it 30 days before its end, R-API-20) needs
no change on the Prometheus host. A pair made by `dmzctl ha add`, or linked by `dmzctl ha peer setup`, has it; an existing pair gets it from its
next `ha peer setup` ([FIELD-OPERATIONS.md](FIELD-OPERATIONS.md) section 11b).

1. **The CA file** (public; the key never leaves the nodes), from either node, the same on both:

       ssh admin@192.168.1.2 sudo dmzctl ha ca show > /etc/prometheus/dmz-pair-ca.pem

   `sudo dmzctl ha ca status` on a node shows the CA's SHA-256 and whether the node's certificate is the CA's (both nodes must show the same CA).
2. **One token for the pair.** Make it on the primary as in step 3 above (`sudo dmzd token create prometheus read > prometheus.token`): the primary tells the backup, which takes it within seconds and honours it (R-API-23); revoking it on the primary removes it from both. Make tokens on the primary, not the standby: a token made on the standby stays on the standby. A pair on a build before R-API-23 needs one token per node, made on the node that checks it.
3. **The scrape job:** each job's `tls_config` becomes `ca_file: /etc/prometheus/dmz-pair-ca.pem` with `server_name: dmzd` (every node
   certificate names `dmzd`, its host name, its own addresses, the VIPs and its overlay addresses), and the targets are both nodes' own
   addresses (`api.listen` of each node, R-CLI-82). The VIP is named in both certificates, but the API listens on the own addresses only
   (R-API-14), so scrape the two nodes; a dashboard shows the pair by its `instance` labels. One job with the one token can list both:

       tls_config: { ca_file: /etc/prometheus/dmz-pair-ca.pem, server_name: dmzd }
       static_configs:
         - targets: ["192.168.1.2:8443"]
           labels: { site: main, node: fw-a }
         - targets: ["192.168.1.3:8443"]
           labels: { site: main, node: fw-b }

4. **Check:** `curl --cacert dmz-pair-ca.pem --resolve dmzd:8443:192.168.1.2 -H "Authorization: Bearer $(cat prometheus.token)" https://dmzd:8443/metrics | head`,
   and the same for the other node with the same token. Without `--resolve`, `curl --cacert dmz-pair-ca.pem https://192.168.1.2:8443/...` works too: the address is
   in the certificate.

On a node with the CA, `dmz_api_cert_pair_ca`, `dmz_api_cert_seconds_left` and `dmz_pair_ca_seconds_left` say whether the certificate is the CA's
and how long it and the CA have left; AL-API-1 (warning) fires when the renewal has failed for two weeks or the CA has less than a year.

A box that Prometheus cannot reach is best scraped over a VPN or the overlay. A timer that posts the socket's output to a Pushgateway works too,
but the Pushgateway keeps the last value of a dead box, so "node down" never fires; it is not shipped.

Not yet exported: DHCP lease counts, dnsdist and Knot Resolver statistics, the HA guard's status JSON, per-zone flow counters.

## Alerts: `GET /v1/alerts`, `POST /v1/alerts/ack`

The engine evaluates every 10 s and on every scrape. A problem fires after its condition has held for its `for` time and resolves after it has been clear as long. A defect fires at once and stays until acknowledged.

| Id | Class | Severity | Condition | for |
|---|---|---|---|---|
| AL-SVC-1 | problem | critical | a managed service is not active | 10 s |
| AL-WAN-1 | problem | critical | the WAN interface has no carrier or is gone | 5 s |
| AL-WAN-4 | problem | critical | `wan.monitor` is on and no uplink target answers (R-ALERT-14) | `down_after` |
| AL-CT-1 | problem | warning | the connection table is over 80 % full | 60 s |
| AL-HA-6 | defect | critical | the `ha_leak` counter rose (HA signalling tried to leave on the WAN, R-SW-2) | 0 |
| AL-HA-20 | problem | critical | this node is in VRRP state FAULT | 5 s |
| AL-RTG-1 | problem | critical | a BGP neighbor is not Established, or BIRD does not answer | 30 s |
| AL-HA-21 | problem | critical | the HA guard stopped (its status file is over 30 s old) | 30 s |
| AL-HA-22 | problem | warning | the peer is not seen on a heartbeat path | 60 s |
| AL-HA-23 | problem | warning | a takeback of the shared WAN failed | 0 |
| AL-HA-25, -30, -31 | problem | warning, critical, critical | the guard's own alarms (flapping path, role-change limiter, peer clock) passed on | 0 |
| AL-TIME-2, -3 | problem | warning | chronyd silent or unsynchronised, or half a second off, for five minutes | 300 s |
| AL-RTG-3, -4 | problem | warning | OSPF has no Full neighbor, or a neighbor is stuck short of Full | 60 s |
| AL-EXP-1 | problem | warning | a runtime switch is over 2 minutes past its `--for` deadline and still on | 0 |
| AL-APPLY-1 | problem | warning | an unconfirmed apply rolls back within a minute | 0 |

The ids are in [ALERT-CATALOGUE.md](ALERT-CATALOGUE.md). Not built yet: the witness and lease alerts (the lease is not built), flapping detection (A-5), push channels
(webhook and mail, D-2; Alertmanager covers them meanwhile), the diagnostics bundle of a defect (H-1), persistence of alert state across a restart, and the alerts of the peer over the HA channel (A-6).

## Prometheus, Alertmanager, Grafana

- `contrib/observability/prometheus/dmzd.yml`: the scrape job (one target per node, token from a file, the self-signed certificate as the CA).
- `contrib/observability/prometheus/dmzd.rules.yml`: forwards `dmz_alert_firing` (so new dmzd alerts need no rule change) and adds what dmzd cannot see about itself: the API is down, no master, two masters, HA flapping, connection table, interface errors, stale WireGuard peers.
- `contrib/observability/alertmanager/alertmanager.yml`: critical alerts go to mail and a webhook (ntfy, Gotify, Matrix), warnings to mail, info nowhere; a down node silences its own warnings.
- `contrib/observability/grafana/dmzd-overview.json` and `provisioning.yml`: one dashboard with alerts, HA state, throughput, errors, connection table, carrier, services, WireGuard.
- **Host metrics** (R-API-15, Q-API-4): `pacman -S dmzd-prometheus` on the node: it pulls in the node exporter, binds it to 127.0.0.1:9100 with only the collectors dmzd passes through, and starts it; dmzd passes it through at `/metrics/node` (fast) and `/metrics/node/slow` (errors and problems), behind the API's token, so no port opens. The jobs `dmzd-node` (15 s) and `dmzd-node-slow` (2 min) in `prometheus/dmzd.yml` scrape them.
- `contrib/observability/grafana/dmzd-system.json`: **the one-page view** (R-API-16): every service dmzd manages and dmzd itself in one table (running, CPU, memory and peak, tasks, restarts, OOM kills), CPU, memory, tasks, restarts, disk IO and pressure per service over time, the services' share of the host's CPU and memory beside packet work, host pressure and the connection table, and the storage that grows (the directories above, filesystems with a days-until-full for /, disk throughput and busy). Needs both jobs, `dmzd` and `dmzd-node`.
- `contrib/observability/grafana/dmzd-host.json`: the host dashboard: CPU by mode and per core, pressure, load; interrupts per CPU and the top sources (NIC queues), NET_RX/NET_TX softirqs, softnet drops and squeezes; memory, swap used and swap in/out; disk throughput, latency, busy, filesystems; NIC errors (kernel and ethtool), TCP/UDP problems, ECC errors and temperatures.
- `contrib/observability/grafana/dmzd-ha-time.json`: the HA guard (running, ready, phase timeline, VRRP state, heartbeat paths, last seen, damping, role-change limiter, WAN holder and lease, the guard's alarms, peer clock) and chrony (synchronised, offset, sources, stratum).
- `contrib/observability/grafana/dmzd-routing.json`: the routing dashboard (internal BGP, R-RTG-10, and OSPF): sessions up and down, whether BIRD answers, the HA state that decides the preferred path, a state timeline, the neighbors, routes imported, best, exported and filtered, flaps, alerts. The rules `DmzBgpFlapping` and `DmzBgpNoRoutes` are in `dmzd.rules.yml`.
- **Logs to Loki with Vector** (R-LOG-13 to R-LOG-16; Q-LOG-4): set `logging.ship.loki` (`url`, and `credentials_file`, `tenant`, `labels`, `buffer_mb` as needed) and apply: dmzd installs Vector, writes `/etc/vector/dmz.toml` (`contrib/observability/vector/dmz.example.toml` shows it; a test keeps it equal to the renderer's output) and runs it; removing the key stops it. On Fedora add Vector's own repository first (Fedora does not package it); `loki/dmzd.rules.yml` holds the Loki ruler rules (dmz_alert lines, error rate by unit, no logs, drop burst); `grafana/datasources.yml` provisions the Loki data source and `grafana/dmzd-logs.json` is the logs dashboard. Standalone nodes need none of it.

A test (`internal/metrics/contrib_test.go`) parses every file and checks that each `dmz_` metric they name is one the exporter writes. The packaging step installs these files (docs/dev/PLAN.md, distribution).

## HA logs: keepalived and the failover scripts (R-HA-56)

On an HA node keepalived and the scripts it runs on a failover (notify.sh, ipv6.sh, wan.sh) do not write to the journal: a journald stuck on a
hung disk would stop them, and with them the failover (Q-HA-53). They write to `/run/dmz/keepalived.log` (tmpfs), and dmzd copies each line into
the journal within a quarter second, so these still work:

```
journalctl -u keepalived          # keepalived's lines and the scripts' lines
journalctl -t dmz-ha              # the scripts' lines only (VRRP state, failures, the steps line)
tail -f /run/dmz/keepalived.log   # the source, also when the journal is not reading
```

A shipper should read the file, not the journal copy: the copies carry `DMZ_FORWARDED=1`. The Vector configuration in
`contrib/observability/vector/` does both (a `file` source on the log, and the copies dropped from its journal source), so each line reaches
Loki once and a stuck journal delays nothing from the file. The file is trimmed at 4 MiB once copied (16 MiB if the journal is not reading);
the file does not survive a reboot; the journal copies do.

## What is missing

See [TODO-OBSERVABILITY.md](../dev/TODO-OBSERVABILITY.md): the HA guard metrics and alerts first (owner: super important), then the other metrics and the rest of the alert work.
