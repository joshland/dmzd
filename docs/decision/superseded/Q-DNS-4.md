---
id: Q-DNS-4
title: "dmz-leased integration gaps"
status: superseded
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md R-DNS-24, formula:docs/LEASED-SPEC.md]
related: []
superseded_by: owner 2026-11-09 (commit 2dd9dcf6)
---

# Q-DNS-4: dmz-leased integration gaps

> **Superseded** (decision audit 2026-12-05) by owner 2026-11-09 (commit 2dd9dcf6): its only action was a plan for the formula side, which is deprecated (owner, 2026-11-09, commit 2dd9dcf6); dmzd's names daemon is R-DNSN. The record is kept as history; its open actions are void.

## Question

No `leased.json`, no Kea `run_script` hook, no package or unit in the formula; `dns-client.lua` is root 0600; the daemon needs to write in `/etc/dmz`.

## Recommendation

Plan the formula side with the dmz-leased branch (its docs are being revised there).

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Plan the formula side together with the dmz-leased branch.

## Actions

- [x] (void: superseded) A joint plan with the leaselinkd `dmz-leased` branch
