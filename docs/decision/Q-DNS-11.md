---
id: Q-DNS-11
title: "Dynamic DNS: which providers, which records, how a WAN change is detected, where the secret lives"
status: decided
raised: 2026-11-25
decided: 2026-11-25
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

Owner (2026-11-25), verbatim: "q-dns-11: overall that is correct. Primary drivers are cloudflare and Route53.  a single consistent approach is best."

What it means: option A's shape, one `ddns:` list with one consistent entry form, change detection, HA rule (only the active node updates) and secret handling for every provider. The providers built first are **Cloudflare and Route53** (the owner's primary drivers); Route53 replaces dyndns2 and RFC 2136 in the first build, which follow when a user needs them, in the same entry form. Route53 is the AWS API (Signature Version 4): hand-written signing on the standard library is the default; an AWS SDK needs a DEPS.md reason. The migrator maps the OPNsense DynDNS entries of the built providers; every other kind is a BY HAND row of `migrate check`.

Owner (2026-11-26), verbatim, on OPNsense's list of DynDNS service types: "All I care about is Route53 at the moemnt, but we should look gofr more of them.  All types should be in next or next-next".

What it adds: Route53 is built first; every OPNsense service type is scheduled, by protocol family, in NEXT (Route53, Cloudflare, dyndns2, the custom URL) or NEXT-NEXT (token-in-URL providers, provider REST APIs, RFC 2136): [ddns-providers.md](../dev/design/ddns-providers.md). The "on request" of the first decision is replaced by that schedule.

## Actions

- [x] Route53 (2.0.9): the `ddns:` list, validation, the plan component, the client against stub servers with SigV4 checked against AWS's examples, the HA rule, `migrate check` rows giving the entry (R-DNS-25 to R-DNS-27, R-MIG-20; docs/admin/DDNS.md).
- [x] Cloudflare (2.0.10, R-DNS-28; owner priority 2): its client, tests, `migrate check` row. (Original action: spec (dns.md: the `ddns:` list, validation, the plan component), the Cloudflare and Route53 clients against stub servers (request signing tested against AWS's published SigV4 examples), the HA rule test, the migrator mapping and its `migrate check` rows.)
- [x] Route53 first (owner, 2026-11-26), then Cloudflare; dyndns2 and the custom URL in NEXT; the other families in NEXT-NEXT ([ddns-providers.md](../dev/design/ddns-providers.md)). Done 2026-12-06 (owner: "Build the rest of the DynDns providers"): dyndns2, custom, the token-in-URL providers, the provider REST APIs and RFC 2136, R-DNS-32 to R-DNS-36, unproven live; the services without a client are listed in docs/admin/DDNS.md.
