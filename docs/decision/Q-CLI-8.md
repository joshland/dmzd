---
id: Q-CLI-8
title: "Request commands with an invalid gateway.yml"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-30, formula:docs/spec/08-vpn.md R-ENR-7]
related: [Q-CLI-3]
superseded_by:
---

# Q-CLI-8: Request commands with an invalid gateway.yml

## Question

`dmzctl vpn request import|add|approve` load the config with validation because the enrolment code needs the model. The formula loaded it raw and worked on an invalid config. Which?

## Recommendation

Refuse.

## Decision

Owner (2026-10-27), verbatim: "We should probably not mess with VPNs if gateway.yml is invalid"

The request commands refuse to run while `gateway.yml` does not validate, and print the validation errors.

## Actions

- [x] `internal/ctl/vpn` loads with validation
- [x] docs/dev/DEVIATIONS.md row
