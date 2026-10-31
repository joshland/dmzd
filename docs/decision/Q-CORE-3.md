---
id: Q-CORE-3
title: "How does dmzd apply network state?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/spec/03-network.md, formula:docs/spec/12-apply.md R-APPLY-48]
related: []
superseded_by:
---

# Q-CORE-3: How does dmzd apply network state?

## Question

Does dmzd write systemd-networkd files, as the formula does, or program links and addresses directly over netlink?

## Context

The goldens are networkd files. Writing them keeps the byte-for-byte comparison; netlink would replace a whole layer at once.

## Recommendation

systemd-networkd files for the parity milestone; netlink only to read observed state.

## Decision

Owner (2026-10-26), verbatim: "Unsure about hwat you mean (then, after the explanation: "networkd files (Recommended)")"

dmzd writes the networkd files the formula writes and reloads networkd as the role does (R-APPLY-48). Direct netlink apply is a later, per-module option.
