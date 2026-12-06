---
id: Q-CORE-1
title: "What is dmzd's first milestone?"
status: superseded
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/spec/README.md]
related: []
superseded_by: owner 2026-11-09 (commit 2dd9dcf6)
---

# Q-CORE-1: What is dmzd's first milestone?

> **Superseded** (decision audit 2026-12-05) by owner 2026-11-09 (commit 2dd9dcf6): the owner deprecated the formula on 2026-11-09 ("The formula was an essay and an experiment", commit 2dd9dcf6): it is no longer a reference, so parity with it is no longer a milestone. The record is kept as history; its open actions are void.

## Question

What must the Go daemon do before anything else is built on it?

## Context

the former platform spec's first-release tier included the WebUI, Terraform, ACME, DDNS and upgrades, which is too much to gate the first release on.

## Recommendation

A parity milestone: dmzd reads today's `gateway.yml`, renders byte-identical goldens, applies them and passes the rig suite.

## Decision

Owner (2026-10-26), verbatim: "OK"

Parity is the first milestone. The formula stays the reference until dmzd passes the rig suite (phases A B C D V W).

## Actions

- [x] the former platform spec (done 2026-10-26)
