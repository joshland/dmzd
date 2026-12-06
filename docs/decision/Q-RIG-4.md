---
id: Q-RIG-4
title: "How a Prometheus polls the rig nodes as a field unit is polled, with no certificate or token handling on the Prometheus side"
status: decided
raised: 2026-11-27
decided:
decider: owner
blocks: [docs/ci/PROXMOX-TUNING.md (load realism), the soak's API load]
spec: [docs/spec/api.md R-API-3, R-API-8, R-API-14, R-API-15, R-API-16]
related: [Q-API-3, Q-API-4]
kind: project
superseded_by:
---

# Q-RIG-4: How a Prometheus polls the rig nodes as a field unit is polled, with no certificate or token handling on the Prometheus side

## Question

The owner wants a Prometheus to scrape the rigs at field cadence, so that the soak, torture and performance runs carry the same API load that a
field unit carries (owner, 2026-11-27: "I need to setup prometheus to poll the rigs to simulate real loads, but we would have to make arrangements to
permit this to work without certs or changing tokens"). Which arrangement should the rig use?

## Context

- On a field unit, Prometheus scrapes `GET /metrics/node`, `/metrics/node/slow` and dmzd's own metrics over the API listener: TLS with dmzd's
  self-signed certificate, and a bearer token of scope read (R-API-3, R-API-15, R-API-16).
- The listener is on a **LAN address only** (R-API-8, R-API-14: never the WAN, never a VIP). A rig DUT's LAN is a bridge local to its Proxmox host
  (isonet*, docs/ci/RIG-NETWORK.md). Only `ens18`, the DUT's WAN, is on the shared network. So a Prometheus on the owner's network cannot reach a
  rig node's API at all, certificates and tokens aside.
- Every rig phase ends with `rm -rf /etc/dmz` (suitelib.ROLLBACK_SH). The API certificate and every token are created again on the next apply, so
  a scrape configured with a token or a pinned certificate breaks after every run.
- The rig nodes already run Alloy, which ships their journal to the rig's Loki over `ens18` (tools/alloy-add.sh). Its configuration lives in
  `/etc/alloy`, which the rollback does not touch.

## Options

- **A. Push from the node (recommended).** Alloy on each rig node scrapes locally and sends the samples to the owner's Prometheus with
  `prometheus.remote_write` over `ens18`, the path Loki already uses. It scrapes the node exporter on 127.0.0.1:9100 (plain HTTP, no token) and
  dmzd's API on the node's own `api.listen` address. For that, the harness creates a read token on the node after every apply and writes it to
  `/var/lib/dmz-rig/prom.token`, which Alloy reads, with `insecure_skip_verify` against dmzd's self-signed certificate. The token changes every run,
  but only the node sees it. The Prometheus side gets a remote-write receiver (`--web.enable-remote-write-receiver`) and nothing per node: no
  certificates and no tokens. dmzd's API carries the same requests at the same cadence as in the field (same handlers, TLS, token check, audit
  line). The difference: the TCP connection starts on the node itself, not on the LAN. Cost: an `alloy-add.sh --metrics URL` block, a harness
  step that mints the token, and `api.listen` in the rig configs.
- **B. Pull through a relay on each rig's client.** cli1, cli2 and sa-cli are on their DUT's LAN and on `ens18`. A small reverse proxy on each
  forwards the owner's Prometheus to the DUT's `api.listen`, adding the token, which the harness copies there after each apply. The scrape crosses
  the LAN as in the field. Cost: a proxy service on three clients, the token copied across nodes on every run, and the clients are also the iperf
  endpoints, so the proxy shares their CPU during a perf run.
- **C. A fixed rig token and certificate restored on every apply.** The harness keeps one token and one key pair in
  `/var/lib/dmz-rig/secrets/` and puts them back after each rollback, so the Prometheus configuration never changes. It still needs B's relay
  (the LAN is not reachable). And dmzd has no import for a token chosen in advance, so this is new product behaviour, which needs its own
  requirement.
- **D. Allow `--listen` on the WAN for the rig.** Reverses R-API-8 for a lab. Rejected: the rig would test a configuration the field must never run.

## Recommendation

A. It needs no product change and no change on the Prometheus side as nodes come and go, and it survives the rollback. It is also the shape that
NEXT-RELEASE's "dmzd asks for the extra packages a feature needs" row points at (Alloy as the box's shipper). The one difference from the field,
that the connection starts on the node itself, does not change what dmzd does per scrape. If the owner wants the scrape to cross the LAN as well,
B can be added later on top of A.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-rig-4: push would be good enough.  Not identical, but very close."

Option A: push from the node (Alloy remote_write); not identical to the field scrape but close enough.

## Actions

- [ ] Owner: a Prometheus with the remote-write receiver on, reachable from 10.77.5.0/24 and 10.77.9.0/24; tell the URL (and basic-auth user, if any, kept in `credentials/`).
- [ ] `tools/alloy-add.sh --metrics URL`: a `prometheus.scrape` (node exporter, dmzd API with the token file) and a `prometheus.remote_write` block, the labels `rig`, `host`, `topology`, `role` as for Loki.
- [ ] The rig nodes get `prometheus-node-exporter` with the dmzd-prometheus drop-in (or the `dmzd-prometheus` package).
- [ ] Harness: after each apply, set `api.listen` in the DUT config and write a read token to `/var/lib/dmz-rig/prom.token` (0600, Alloy's group).
- [ ] docs/ci/RIG-ACCESS.md: where the rig metrics are and how to read them.
