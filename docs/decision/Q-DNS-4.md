---
id: Q-DNS-4
title: "dmz-leased integration gaps"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md R-DNS-24, formula:docs/LEASED-SPEC.md]
related: []
superseded_by:
---

# Q-DNS-4: dmz-leased integration gaps

## Question

No `leased.json`, no Kea `run_script` hook, no package or unit in the formula; `dns-client.lua` is root 0600; the daemon needs to write in `/etc/dmz`.

## Recommendation

Plan the formula side with the dmz-leased branch (its docs are being revised there).

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Plan the formula side together with the dmz-leased branch.

## Actions

- [ ] A joint plan with the leaselinkd `dmz-leased` branch
