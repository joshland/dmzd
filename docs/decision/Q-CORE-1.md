---
id: Q-CORE-1
title: "What is dmzd's first milestone?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/PLATFORM-SPEC.md 16, formula:docs/spec/README.md]
related: []
superseded_by:
---

# Q-CORE-1: What is dmzd's first milestone?

## Question

What must the Go daemon do before anything else is built on it?

## Context

PLATFORM-SPEC's first-release tier included the WebUI, Terraform, ACME, DDNS and upgrades, which is too much to gate the first release on.

## Recommendation

A parity milestone: dmzd reads today's `gateway.yml`, renders byte-identical goldens, applies them and passes the rig suite.

## Decision

Owner (2026-10-26), verbatim: "OK"

Parity is the first milestone. The formula stays the reference until dmzd passes the rig suite (phases A B C D V W).

## Actions

- [x] PLATFORM-SPEC decisions table and section 16 (done 2026-10-26)
