---
id: Q-API-4
title: "Host metrics (CPU, memory, swap, IO, interrupts) for Prometheus: a separate exporter port, a pass-through in dmzd, or dmzd's own collectors"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/api.md (R-API-15)]
related: [Q-API-3, Q-FW-16]
superseded_by:
---

# Q-API-4: Host metrics for Prometheus

## Question

Owner (2026-11-25), verbatim: "We need to review the grafana panels as well. I have dmzd exporting everything, we want io, swap, memory, cpu, and important interrupt details.  We might want to consider a slower cadence pulling error stats and other problems." dmzd's `/metrics` has no host metrics. Asked whether the Prometheus node exporter would be "a pass through for dmzd or a separate instance/port locally?"

## Options

- **A. A separate `node_exporter` port** (:9100 on a LAN address): a second scrape target, a second open port on the firewall (the Q-FW-16 question), its own TLS and authentication or none.
- **B. A pass-through in dmzd** (recommended): `node_exporter` listens on 127.0.0.1:9100 only; dmzd serves its output on the API listener (R-API-14) behind the same TLS and token, as fixed collector sets: a fast one (scraped with dmzd's 15 s) and a slow one for error and problem counters (60 s to 5 min).
- **C. dmzd's own collectors** reading /proc and /sys: no extra process, but a re-implementation of what node_exporter does.

## Recommendation

B: no new port and no second credential, the firewall unchanged, the standard metric names Grafana dashboards understand, and a pair stays two targets.

## Decision

Owner (2026-11-25), verbatim: "Pass throug."

What it means: B. R-API-15: `GET /metrics/node` (fast set) and `GET /metrics/node/slow` (problems) on dmzd's API, scope read, proxied to a node exporter on 127.0.0.1:9100 with fixed collector sets the request cannot change; a 503 that names the fix when the exporter does not answer. The `dmzd` package offers `prometheus-node-exporter` and ships a drop-in that binds it to 127.0.0.1 and turns on the interrupt, softirq and ethtool collectors. The contrib Prometheus config gets the two jobs and Grafana a host dashboard.

Follow-up, owner (2026-11-25), verbatim: "let's make a package dmzd-prometheus - it's basically a dependency package, but it can perhaps optimize the default promethues exporter config for working with our deployment of arch and this box - what do you think?" Built as R-API-15 describes: the drop-in moved from `dmzd` into `dmzd-prometheus`, which also turns off every collector dmzd does not pass through and enables the exporter.

A unix socket between dmzd and the exporter (systemd socket activation, `--web.systemd-socket`) was considered and set aside, owner (2026-11-25), verbatim: "it is not native, it just uses a wrapper - there is no value in that." The exporter stays on 127.0.0.1:9100.

## Actions

- [x] Spec R-API-15, the proxy with tests, the packaging drop-in, the Prometheus jobs, the `dmzd-host` dashboard (this commit).
- [ ] Debian and RPM: the exporter's package and unit names differ (`prometheus-node-exporter`, `golang-github-prometheus-node-exporter` / `node_exporter.service`); their drop-ins when those channels carry the daemon.
- [ ] Field: `pacman -S dmzd-prometheus` on the field unit, `systemctl cat prometheus-node-exporter` (the Arch unit's ExecStart variable and hardening), and both paths from its Prometheus.
