---
id: Q-SEC-5
title: "Let's Encrypt (ACME): which services get a certificate, which challenge, renewal, the HA pair, and the clients that pin dmzd's certificate"
status: open
raised: 2026-11-25
decided:
decider: owner
blocks: []
spec: [docs/spec/api.md (R-API-14), docs/spec/webbs.md, docs/spec/security.md (R-SEC-41), docs/dev/DEPS.md]
related: [Q-DNS-11, Q-API-3]
superseded_by:
---

# Q-SEC-5: Let's Encrypt (ACME): which services get a certificate, which challenge, renewal, the HA pair, and the clients that pin dmzd's certificate

## Question

Owner, 2026-11-24: "add letsencrypy to next". Nothing exists today. The API and webbs use dmzd's own self-signed certificate, and clients pin its SHA-256: `dmzctl --host`, the Terraform provider's `cert_sha256`, and `dmz-mcp`. OPNsense's AcmeClient is a BY HAND row of `migrate check`.

## Context

- A certificate needs a public name for the box, which is what Q-DNS-11 gives a DHCP WAN.
- HTTP-01 needs port 80 open on the WAN to the box itself, which the firewall does not do today.
- A pinned client breaks on every renewal unless it pins the key, not the certificate, or trusts the public chain.

## Options

- **A. DNS-01 through the Q-DNS-11 providers, for the API and webbs only** (recommended). Same protocols, same secrets, no port on the WAN. Renew at two-thirds of the lifetime and reload the API and webbs without a restart. Each node of a pair gets its own certificate for its own name (no shared private key). The pinning clients learn a second mode: trust the public chain for a named host (`--host name`, `cert_sha256` empty). The SHA-256 pin stays for the self-signed default. Dependency: `golang.org/x/crypto/acme` (already in the x/ family; a DEPS.md row) rather than a hand-written ACME client.
- **B. HTTP-01.** Simplest challenge, any DNS provider. It needs a WAN rule for port 80 to the box and a small responder, and fails behind CGNAT and on a pair's standby.
- **C. A + certificates for forwarded services** (a reverse proxy in front of port forwards). It's a new service (TLS termination), much larger, and overlaps a proxy the admin may already run.
- **D. No ACME in dmzd.** Document how to drop a certificate from an external ACME client into `/etc/dmz/api.crt`, and make the API and webbs reload it.

## Recommendation

A, with D's reload as its first step (a certificate file that changes is picked up without a restart). That is useful on its own and is what renewal needs anyway. C later, only if a field unit asks.

## Decision

Not decided.

## Actions

- [ ] Reload of a changed certificate (API, webbs) with a test; the ACME client (DNS-01) with a stub-ACME test; the chain-trust mode in `dmzctl --host`, the Terraform provider and `dmz-mcp`; DEPS.md row; `migrate check` maps AcmeClient's DNS-01 entries.
