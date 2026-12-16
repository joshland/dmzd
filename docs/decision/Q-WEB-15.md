---
id: Q-WEB-15
title: "The home page's landing view: traffic by zone, CPU, memory and storage, from where"
status: decided
raised: 2026-12-15
decided: 2026-12-15
decider: owner
blocks: []
spec: [spec/api.md]
related: [Q-WEB-14, Q-API-4]
superseded_by:
kind:
---

# Q-WEB-15: The home page's landing view, and where its numbers come from

Decision: A: dmzd samples zone traffic, CPU, memory and storage itself, keeps about an hour in memory, and serves it read-only to the page's default view.

## Question

Owner (2026-12-15), verbatim: "ok, we have prometheus and grafana.  We should have some kind of landing page that display's information.  The default page for the UI should show some details about traffic by zone, CPU, memory, storage."

Where the page gets those numbers.

## Context

dmzd's `GET /metrics` has each configured interface's byte counters (`dmz_link_rx_bytes_total`, `dmz_link_tx_bytes_total`, label `iface`) and the conntrack fill; `GET /metrics/node` passes the node exporter through (R-API-15: cpu, meminfo, filesystem) when `dmzd-prometheus` is installed. The Prometheus server and the Grafana dashboards (`contrib/observability`) run off the box; a home box usually has neither.

## Options

- A: dmzd samples the zone counters, `/proc/stat`, `/proc/meminfo` and the filesystems itself, keeps about an hour in memory, and serves it on a new read-only `GET /v1/overview`; the page draws it. Works on a bare box, no dependency.
- B: the page queries a Prometheus server through dmzd. Long history, but only where one is set up; a configured URL and a proxy.
- C: A, plus an "Open in Grafana" link when a Grafana address is configured.

## Recommendation

A: the page works on every box; long history stays in Prometheus and Grafana for the admins who run them.

## Decision

Owner (2026-12-15), verbatim, to the recommendation of A: "yes, let's do that."

The page's default view is an overview: each zone's receive and transmit rate, CPU use, memory use, each filesystem's fill and the conntrack fill, over the last hour, from samples dmzd takes itself; `GET /v1/overview`, scope `read`. Nothing is kept on disk; a restart starts the history again. Prometheus and Grafana are unchanged.

## Actions

- [ ] Spec: R-API-27 in api.md.
- [ ] Build on the `ui-dev` branch, with made-up samples in dmzd-uidemo for the owner's review.
