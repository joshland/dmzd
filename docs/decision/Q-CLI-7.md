---
id: Q-CLI-7
title: "dmz-setup --edit on the primary: a new HA secret"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-37]
related: [Q-CLI-5]
superseded_by:
---

# Q-CLI-7: dmz-setup --edit on the primary: a new HA secret

## Question

The primary's "generate a new shared secret" question defaults to yes, so every `--edit` on the primary rotates the secret (the formula's behaviour). Keep it?

## Recommendation

Keep it.

## Decision

Owner (2026-10-27), verbatim: "c. i think so, rotating keys is a path to longevity"

The default stays yes: an `--edit` on the primary generates a new secret unless the operator answers n. The new secret is printed once and written to `ha.auth_pass_file`; the other node needs it.

## Actions

- [x] no change in code
