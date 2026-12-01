---
id: Q-SEC-6
title: "One certificate, or one certificate authority, for the API of both nodes of a pair"
status: decided
raised: 2026-11-29
decided: 2026-11-29
decider: owner
blocks: []
spec: [docs/spec/api.md (R-API-3, R-API-5, R-API-15), docs/spec/cli.md (R-CLI-79, R-CLI-82), docs/contracts/peer-sync.md]
related: [Q-SEC-5, Q-HA-32, Q-API-4]
superseded_by:
---

# Q-SEC-6: One certificate, or one certificate authority, for the API of both nodes of a pair

## Question

Owner (2026-11-29, after the field unit's `ha add`), verbatim: "I also think that both firewalls should either use a common certificate, or have a common certificate authority.  It is making promtheus setup too complicated."

Which of the two, and what the peer sync and `ha add` do with it.

## Context

Each node's API listener serves its own self-signed ECDSA P-256 certificate, made beside its key on first start (R-API-3). After `ha add` each node
listens on its own address (R-CLI-82), so Prometheus (`/metrics`, `/metrics/node`, R-API-15) and dmz-mcp see two unrelated self-signed certificates: a
scrape job needs a separate TLS config per target, or certificate checks turned off. The peer sync pins the other node's leaf certificate by SHA-256
(`admin.peer.api_cert_sha256`, R-API-5, peer-sync contract); `ha add` does not fill `admin.peer` today (R-OVL-5 not built).

## Options

- **A. One certificate and key for the pair.** The primary makes it (SANs: both own addresses, the shared addresses, the host names); `ha add` and
  `bootstrap --join` carry it in the secrets bundle. Prometheus trusts one file. Cost: the private key lives on both nodes; the peer pin then proves "a
  node of this pair", not which node; renewal touches both at once.
- **B. A pair CA.** The primary makes a CA; each node gets its own key and a certificate signed by it (SANs: its own address, the shared addresses, its
  host name). Prometheus and dmz-mcp trust the CA file (`tls_config.ca_file`) for every target. Each node keeps its own key; the peer sync can keep the
  per-node pin or verify the CA plus the node's name. Cost: a CA key to keep (on the primary only, or in the bundle so either node can issue), and
  renewal of the node certificates. It is also the start of the fleet mutual TLS that R-API-3 lists as a gap.
- **C. Keep per-node self-signed certificates; dmzd prints the Prometheus config.** `dmzctl` writes a scrape config with each node's certificate.
  Cost: does not make the setup simpler, only generated.

## Recommendation

B: one file to trust for every target and the VIP, each node still has its own key (a node's pin and its compromise stay its own), and it extends to a
fleet. Sub-question for the owner: whether the CA key is kept on the primary only, or carried to the secondary so that either node can renew.

## Decision

Owner (2026-11-29), verbatim: "I think that a pair CA is the most practical."

Option B. The pair has a CA; each node has its own API key and a certificate signed by the pair CA (SANs: its own address, the shared addresses, its
host name); Prometheus and dmz-mcp trust the CA file for every node and the VIP. The CA key: in the same answer the owner set the rule for secrets,
verbatim: "per-node secrets is a core requirements. Other secrets are common across the units." The CA key is not a node's own secret, so it is
common: `ha add` and `bootstrap --join` carry it, and either node can issue or renew. (This is the reading of the rule; the owner may correct it.)

## Actions

- [x] The spec change: R-API-3 and R-API-5 (pointing at the pair CA), the new R-API-18 (the CA), R-API-19 (the node certificate), R-API-20 (issue and renewal by the daemon, AL-API-1), R-API-21 (the peer check), R-API-22 (`dmzctl ha ca`, dmz-mcp and Terraform `ca_file`); R-CLI-79 and the ha-add contract (the bundle carries the CA key and certificate), R-CLI-84 (`ha peer setup` makes and seals the CA), R-SEC-47 (the CA key is common), R-OVL-5, R-AI-2 and R-AI-11; the peer-sync contract (the pin becomes the fallback); the Prometheus contrib config, OBSERVABILITY.md (*Scraping a pair*), FIELD-OPERATIONS.md 11b and ALERT-CATALOGUE.md (2026-11-30).
- [x] Build it, with tests naming the R-ids (2026-11-30, on the branch; not yet run on the local bed, a rig or the field pair).
- The open sub-question of the recommendation is settled by the decision's reading of the owner's rule: the CA key is common (carried to the secondary), so either node renews its own certificate. The peer sync verifies the CA and the address dialled, so a renewal needs no new pin; the pin stays as the fallback for the upgrade window. A standalone node keeps its self-signed certificate (no pair, no CA).
