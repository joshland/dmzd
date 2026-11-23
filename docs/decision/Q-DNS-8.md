---
id: Q-DNS-8
title: "Which DNS names may a LAN client claim through its DHCP hostname?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-8 (docs/dev/REMEDIATION_PLAN.md)]
spec: [dns-names.md, dns.md, dhcp.md]
related: [Q-DNS-5, Q-DNS-6, Q-DNS-7]
superseded_by:
---

# Q-DNS-8: Which DNS names may a LAN client claim through its DHCP hostname?

## Question

A LAN client chooses its own DNS name by sending a DHCP hostname, and the last lease to be committed wins. Which names should be refused, and can a name be
taken from another host (review item S-8)?

## Context

- `internal/leasezones` (around `leasezones.go:129-199`) accepts any valid single-label name. That includes `wpad`, `isatap` and `localhost`, and a name
  another host already holds.
- **WPAD:** a client that names itself `wpad` becomes the web proxy that Windows (and other WPAD-aware) clients find automatically, so it sees their web
  traffic.
- **Hijacking:** a client that takes another host's dynamic name (for example `nas`) receives that host's connections.
- An events-scope API token can do the same through the DNS events API.
- Static names (`dns.overrides`, reservations) are not affected if they take precedence; check that they do.

## Options

- A. **A denylist plus first-holder-keeps.**
  - Refused names: `wpad`, `isatap`, `localhost`, any name in `dns.overrides` or a reservation, and an admin-extendable list.
  - A dynamic name stays bound to the MAC that holds it until that lease expires or is released. A second client asking for it gets no name, and an event is
    logged.
- B. **The denylist only.** Hijacking between dynamic names stays possible.
- C. **Keep it**, and document that a LAN client can claim any name.

## Recommendation

A. WPAD hijacking is a well-known way to take over web traffic on a LAN, and the last-wins rule makes impersonation trivial. Both are cheap to stop in one
place.

## Decision

Owner (2026-11-10), verbatim: "q-dns-8: option a"

A denylist plus first holder keeps. Lease names refuse `wpad`, `isatap`, `localhost`, any name in `dns.overrides` or a reservation, and an admin-extendable list. A dynamic name stays bound to the MAC that holds it until that lease expires or is released; a second client asking for it gets no name, and an event is logged. Work item S-8.

## Actions

- [x] The owner picks (option A, 2026-11-10).
- [x] dns-names.md requirement R-DNSN-12 (built in 1.33.4); the lease-event format is unchanged. Left: the admin-extendable list (needs a `dns` key and a schema entry under `reference/`).
- [x] Unit tests with hostile hostnames and a name contest between two MACs.
