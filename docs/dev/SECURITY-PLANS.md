# Security plans

Ideas logged for future security work (owner request 2026-11-23). None of this is a requirement or is built. The bring-up freeze applies (until M3 of [AUDIT-2026-11-21.md](AUDIT-2026-11-21.md)), and each item has a row in the frozen requests of [NEXT-RELEASE.md](NEXT-RELEASE.md). The current security requirements are in [../spec/security.md](../spec/security.md). When an item starts, it becomes requirements there (or in a new area) and decision records.

## 1. Intrusion detection and prevention (IDS/IPS)

### 1.1 The candidates

| Engine | Strengths | Weaknesses for dmzd | Fit |
|---|---|---|---|
| **Suricata** | multi-threaded; inline IPS through nftables `queue` (NFQUEUE) or passive IDS through AF_PACKET; EVE JSON output (alerts, flows, DNS, TLS, HTTP metadata) that suits Alloy/Loki; free ET Open rules plus `suricata-update`; `suricata -T` checks a configuration | memory and CPU cost; inline mode adds latency and is a failure point | **recommended first choice** |
| Snort 3 | mature; Talos rules; OpenAppID application detection | rules with the shortest delay need a subscription; on Arch only in the AUR; fewer Linux-native inline options | alternative if a site needs Talos rules |
| Zeek | deep protocol logs, scriptable; an excellent monitor | no blocking (not an IPS); its own log format | later, as a complement for forensics |
| CrowdSec | blocks by behaviour from logs (ssh, webbs, the API); has an nftables bouncer; shared blocklists | not packet inspection; needs a cloud account for the shared lists | complement, for the box's own services |

**Recommendation to start from:** Suricata, IDS mode first, IPS later behind a decision.

### 1.2 Integration sketch

- **Config:** a top-level `ids:` block in the typed model: `enabled`, `mode` (`ids` | `ips`), `zones` or interfaces to watch (the WAN by default), `rulesets` (ET Open by default) with categories turned off or on, `fail` (`open` | `closed`, IPS only), and `update` (schedule, or `manual` for boxes without internet).
- **HOME_NET is derived, never typed:** dmzd already knows every zone, `remote_networks`, VIP and the WAN. Suricata's `HOME_NET` and `EXTERNAL_NET` are rendered from the same model, so they cannot drift from the firewall.
- **Rendering:** `suricata.yaml` and the rule selection come from the typed model and are checked with `suricata -T` before they are used. The same rule applies to rule updates: a new rule set is tested with `-T` before reload, and a failed test keeps the old rules and raises an alert. A rule update can never take the box down.
- **IDS mode:** AF_PACKET on the chosen interfaces. It is passive: no change to forwarding, and a crash loses only visibility.
- **IPS mode:** an nft `queue` statement in dmzd's forward chain, after the established/related fast path (so only new flows, or chosen zones, pay the cost), with `flags bypass,fanout`. With `bypass`, packets pass when Suricata is not running (fail-open). Fail-closed needs an owner decision per site: it keeps attacks out while Suricata is down, but stops every new connection. The rule goes into the rendered ruleset (golden change, `nft -c`).
- **Blocking on alerts (optional, later):** chosen alert classes add the source to a dynamic nft set with a timeout. The management networks, the HA peer and the configured `remote_networks` are never added. Every block shows in the journal and in metrics.
- **Alerts and evidence:** EVE JSON goes to the journal and Loki, with alert ids in [../admin/ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md) (engine down, kernel drops above a threshold, rule update failed, IPS bypassing). Metrics: packets, drops, alerts per second, rule count, rule age. Doctor reports `ids` enabled but not running, and rules older than N days.
- **HA:** both nodes run the engine. Flow state is not synced (conntrackd syncs conntrack only), so a failover loses Suricata's stream context for open flows. That is acceptable for IDS, and for IPS it needs a stated rule.
- **Privacy:** EVE logs carry users' traffic metadata (DNS names, TLS SNI, HTTP hosts). Retention and what leaves the box belong in a decision. By default, alerts only, no full flow logs.
- **Sizing:** a hardware guide for throughput with IDS and with IPS. The load test of [../ci/PERFORMANCE_TEST.md](../ci/PERFORMANCE_TEST.md) gains an IDS on/off column.
- **Packaging:** check whether `suricata` is in the Arch repositories or only the AUR before choosing. It is an optional feature package (`dmzd-features` tier), never a dependency of the core.

### 1.3 Testing

- Unit and golden tests: the rendered `suricata.yaml` and the nft `queue` rule from the typed model, checked with `suricata -T` and `nft -c`.
- Local KVM bed: a client sends a known test signature (for example an HTTP request matching an ET Open test rule). IDS mode logs it. IPS mode drops it and the next clean flow still passes. With Suricata stopped, IPS with `bypass` still forwards.
- Rig: throughput with IDS and IPS, and a failover with IPS on.

### 1.4 Open questions (for when it starts)

1. IDS only, or IPS too, and fail-open or fail-closed?
2. Suricata, or a site need for Snort/Talos?
3. Automatic blocking from alerts: wanted, and with what limits?
4. What EVE data may leave the box (Loki), and for how long?

## 2. Other security ideas, logged

| Idea | Note |
|---|---|
| **Secure Boot** for the images | `sbctl` signing plus limine's enrolled config hash ([IMAGE-BUILD-PLAN.md](IMAGE-BUILD-PLAN.md) section 3) |
| **Signed images** | the same key model as the packages ([../ci/signing/](../ci/signing/README.md)) |
| **Vulnerability scan of the image package set** | `arch-audit` in the image CI job; a doctor finding for installed packages with known CVEs |
| **DNS blocklists (RPZ)** in the resolver | per zone, from a typed list of feeds; the same test-before-reload rule as IDS rules |
| **GeoIP / reputation sets** in nftables | dynamic sets from feeds, never applied to management or peers |
| **TPM-sealed secrets** | HA and sync keys sealed to the box's TPM and measured boot; makes stolen disks useless |
| **Mandatory access control** for dmzd's helpers | AppArmor or systemd sandboxing tightened per unit (the bird unit's sandbox work is a start) |
| **auditd rules** for `/etc/dmz` and the secret files | who changed the configuration, beyond the operations journal |
