---
id: Q-LOG-4
title: "Logs in RAM by default, few local writes on flash, and optional shipping to Loki with Vector"
status: decided
raised: 2026-11-28
decided: 2026-11-28
decider: owner
blocks: [R-LOG-1, R-LOG-11]
spec: [docs/spec/logging.md, docs/spec/dns.md, docs/spec/paths.md]
related: [Q-LOG-1, Q-LOG-3, Q-RIG-4, Q-API-4]
superseded_by:
---

# Q-LOG-4: Logs in RAM by default, few local writes on flash, and optional shipping to Loki with Vector

## Question

How should a dmzd node keep its logs and send them off the box? The owner's design goal is a ring buffer in RAM that cuts disk writes during operation. The observability
stack is Prometheus, Grafana and Loki, and there must also be a standalone mode with no servers.

## Context

- R-LOG-1 and R-LOG-11 put a log shipper out of scope: dmzd writes to the journal and ships nothing. The journal uses the distribution's default storage, which is persistent on disk.
- The metrics side is already built. dmzd serves `/metrics` (R-API-15, R-API-16, R-ALERT-4) and runs its own alert engine, and `contrib/observability/` has the Prometheus,
  Alertmanager and Grafana configuration. Logs are the missing piece.
- The rig ships logs to Loki with Grafana Alloy (`tools/alloy-add.sh`). Arch's `grafana-alloy` is built without journal support, so the rig installs the upstream binary.
- dmzctl reads the journal directly (`conn drops`, DHCP history, `diag`, `selftest`), so the journal must stay readable on the box in every mode.
- The DNS query log (R-LOG-6) is written to a persistent journal namespace, `dmz-dns`, when a zone turns it on.
- Storage today is SSD everywhere. HDD, SD and eMMC will come later.

## Options

- A. Leave it as it is: a persistent journal, and no shipper. This writes the most and gives no Grafana view of logs.
- B. Build a shipper into dmzd that pushes to Loki's HTTP API. It needs no extra package, but retries, buffering and TLS are real code to maintain.
- C. **The journal in RAM with a size cap, a small on-disk namespace for important events, and Vector shipping to Loki when it is turned on.** Vector reads the journal through
  `journalctl`, so the Arch build problem does not apply. It has a built-in Loki output with labels, batching, TLS, authentication and a buffer for when Loki is down.

## Recommendation

C, with these parts:

1. **Two modes.** *Standalone* (the default): logs in RAM, the event namespace on disk, the views are dmzctl, and dmzd's alert engine judges the metrics. *Connected*: the same
   on the box, plus Vector shipping to Loki and Prometheus scraping `/metrics` as it does today. Connected only adds: when Loki or Prometheus is unreachable, the box behaves
   exactly as in standalone mode.
2. **The journal in RAM.** dmzd writes a journald drop-in with `Storage=volatile` and `RuntimeMaxUse=`. The size is a config key. dmzd also recommends a size from the node's
   RAM, and `dmzctl doctor` and the plan say when the configured size is far from that recommendation. Proposed key: `logging.journal.ram`, default `auto`.
3. **A storage profile.** Proposed key: `logging.storage: auto | ssd | hdd | flash`. `auto` detects flash from the root device (`mmcblk*`, or an SD or eMMC device) and
   otherwise reads `queue/rotational`. *flash* limits local writes heavily: a small event namespace, a long sync interval, the DNS query log in RAM only, and the operations
   journal (Q-LOG-3) inside the event namespace with no files of its own. On *ssd* and *hdd* the limits are looser.
4. **The event namespace.** This is a persistent journal namespace for applies, rollbacks, HA state changes, takeovers and alerts, so a reboot or crash still leaves the
   evidence. It has a size cap, which is smaller under *flash*.
5. **The DNS query log is local only when there is no Loki.** In connected mode the query log goes to Loki and stays in RAM on the box, long enough for Vector to read it.
   In standalone mode it is written locally as today, in RAM only under *flash*.
6. **Vector is configured by dmzd.** The key `logging.ship.loki` sets the URL, the credentials file and the tenant. dmzd asks for the `vector` package only when shipping is
   on, and writes the configuration with stable labels: node, HA role, zone, unit and tag (`dmz-drop`, `dmz-ha`, `dmz-dns`). The Grafana dashboards and the Loki alert rules
   in `contrib/observability/` are written against those labels.

## Decision

Owner (2026-11-28), verbatim:

- "Vector sounds like a good fit - does that allow shiping logs directly to loki?  The observablity strategy dedends upon prom, grafana, and loki.  We should keep that, but we shoudl also have a standalone/limited option"
- "1. today we have ssd everywhere, but hdd, sd and eMMC will probably exist later.  2. DNS query should onlyl happen locally when we don't have loki.   The ram journl should have recommendations from dmzd and tunable adjustment in the config file. For eMMC or SD we should have heavily constrained local writes."

- On the three points left (the key names and `auto` detection; the events kept on disk; measuring the disk writes first): "vector: 1: ok, 2: good start, and ok, 3: yes, please measure the disk writes during soak."

Option C as recommended. The keys are `logging.journal.ram` (default `auto`, a size recommended from the node's RAM), `logging.storage: auto | ssd | hdd | flash`
(`auto` detects SD and eMMC as flash) and `logging.ship.loki`. The events kept on disk are a starting set: applies, rollbacks, HA state changes, takeovers and
alerts. The DNS query log is stored locally only when there is no Loki. Before the defaults are chosen, the soak measures each unit's disk writes.

## Actions

- [ ] Spec: change R-LOG-1 and R-LOG-11, and add requirements for the RAM journal, the storage profile, the event namespace and Vector shipping (docs/spec/logging.md).
- [ ] Spec: change R-LOG-6 and R-DNS-17 so the query log is stored locally only without Loki (docs/spec/dns.md), and update paths.md.
- [ ] Schema and config: add `logging.journal.ram`, `logging.storage` and `logging.ship.loki` (a decision on reference/gateway.schema.json goes to the owner).
- [ ] Measure the disk writes of each unit during the soak (journal, Kea lease file, Knot Resolver cache) before the defaults are chosen.
- [x] contrib/observability: add the Vector example, the Loki alert rules and a Grafana logs dashboard.
- Note (2026-11-30): `logging.ship.loki`, `logging.journal.ram` and `logging.storage` are accepted by the validator and the model; the schema and the apply wiring are open.
