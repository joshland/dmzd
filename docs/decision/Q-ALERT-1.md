---
id: Q-ALERT-1
title: "Which channels does dmzd push alerts to in the first release?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: [PLATFORM-ALERTING D-2]
spec: [formula:docs/PLATFORM-ALERTING.md 4]
related: [Q-LEASE-5]
superseded_by:
---

# Q-ALERT-1: Which channels does dmzd push alerts to in the first release?

## Question

PLATFORM-ALERTING D-1 makes alerts visible locally (API, `dmzctl alerts`, WebUI, journal, metrics). Which push channels does dmzd itself send to?

## Context

A homelab with Prometheus or Loki can route alerts from the metrics or the journal already. A home or small-office user usually has neither, so without a push channel a
critical alert (the witness is down, a rollback happened) is only seen when someone looks. Pushes must be queued and retried, because the WAN may be the thing that is down
(D-2).

## Options

- None in dmzd: local only; users route from metrics or the journal.
- A signed JSON webhook only; ntfy, Gotify, Matrix, Slack and similar take it directly or through a small bridge.
- Webhook and e-mail (SMTP through a relay the user names).
- Webhook, e-mail and native ntfy.

## Recommendation

Webhook and e-mail. The webhook covers the self-hosted notifiers; e-mail is the one channel every user has. Everything else goes through the webhook.

## Decision

Owner (2026-10-27), verbatim: "for the moemnt that's fine, this will need refinement."

Webhook (signed JSON) and e-mail (SMTP through a relay the user names) for the first release; other channels through the webhook. To be refined: a later record when the design is revisited.

## Actions

- [x] PLATFORM-ALERTING D-2: the two channels (done 2026-10-27)
