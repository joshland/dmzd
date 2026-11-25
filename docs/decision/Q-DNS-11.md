---
id: Q-DNS-11
title: "Dynamic DNS: which providers, which records, how a WAN change is detected, where the secret lives"
status: open
raised: 2026-11-25
decided:
decider: owner
blocks: [the first field unit's DynDNS entries (BY HAND today)]
spec: [docs/spec/dns.md, docs/spec/ipv6.md (R-HE-5, R-HE-6), docs/spec/security.md (R-SEC-41), docs/spec/migrate.md]
related: [Q-SEC-5, Q-MIG-5]
superseded_by:
---

# Q-DNS-11: Dynamic DNS: which providers, which records, how a WAN change is detected, where the secret lives

## Question

Owner, 2026-11-24: "DynDNS does need to be dealt with, add that to NEXT". dmzd updates only the HE tunnel endpoint (R-HE-5, R-HE-6). OPNsense's other DynDNS entries (`section dyndnses`, the DynDNS plugin) are BY HAND rows of `dmzctl migrate check` today, and the first field unit has some. What does dmzd support, and how?

## Context

- The HE update already has the pieces: a timer and a hook that run `dmzctl ipv6 tunnel update --if-changed` when the WAN address changes (R-HE-6), and a secret file under `/etc/dmz/secrets` (R-SEC-41).
- A shared-WAN or VIP pair must update from the active node only, or the record flaps between the nodes' addresses.

## Options

- **A. Three protocols, one `ddns:` list** (recommended): each entry is `{protocol, name, server?, zone?, secret_file, ipv4: true, ipv6: false}`.
  - `rfc2136`: TSIG-signed DNS UPDATE (an own BIND or Knot, many registrars).
  - `dyndns2`: the HTTP protocol that dyndns, No-IP, Dynu, OVH, Google Domains successors, and most routers speak.
  - `cloudflare`: the Cloudflare API with an API token.

  Change detection reuses the HE path: the same networkd hook and timer run `dmzctl ddns update --if-changed`, which compares the WAN address with the last address each entry sent. On a pair, only the node holding the WAN VIP or lease updates (the HA state already decides that for the HE update). The migrator maps the OPNsense kinds that match the three protocols; every other kind stays a BY HAND row, named with its provider. Spec: a new `ddns` block in dns.md and validation rules; a plan component; golden: one new example (owner-owned, so its addition needs the owner); tests for each protocol against a stub server; `migrate check` rows.
- **B. dyndns2 only.** It covers most providers with one client. Cloudflare and RFC 2136 users stay BY HAND.
- **C. A hook only.** dmzd runs an admin-supplied script with the new address. Nothing to maintain per provider, but nothing is checked, migrated or tested.

## Recommendation

A. The field unit needs more than one kind, and RFC 2136 and Cloudflare are the two that dyndns2 does not cover. The detection, the HA rule and the secret handling already exist for the HE update, so most of the work is the three small clients and their tests. Name: `ddns`.

## Decision

Not decided.

## Actions

- [ ] Spec (dns.md, validation, the plan component), the protocols' stub-server tests, the HA rule test, the migrator mapping and its `migrate check` rows.
