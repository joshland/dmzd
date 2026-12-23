---
id: Q-RT-4
title: "A dmzctl command to list, add and remove static routes"
status: open
raised: 2026-12-22
decided:
decider: owner
blocks: []
spec: [docs/spec/routing.md, docs/spec/cli.md]
related: [Q-RT-1, Q-RT-2, Q-NET-11]
issues: []
superseded_by:
kind:
---

# Q-RT-4: A dmzctl command to list, add and remove static routes

Decision: Not decided.

## Question

Should `dmzctl` have a `route` command for the top-level `routes:` section of dmzd.yml, and what shape should it have? Owner (2026-12-22): "I think that i need a command for manipulating static routes."

## Context

`routes:` (R-RT-1 to R-RT-7) has the keys `to`, `via`, `zone`, `metric` and `name` (internal/validate/routes.go:19). The OPNsense migrator writes it (R-MIG-10) and the validator checks it. But the only way to change it is `dmzctl edit`. `dmzctl ifconfig set --route NET,VIA` is a different thing: routes on a plain interface in node.yml (R-CLI-117). `dmzctl addr list|add|rm` is the model: it edits through the same validated, confirmable path (`cli.EditFlags`).

## Options

- **A (recommended): `dmzctl route list | add | rm`** on dmzd.yml.
  - `route list`: one line per route (to, via, the zone it lands in, metric, name). With `--live`, it also says whether the kernel has the route.
  - `route add NET VIA [--name TEXT] [--metric N] [--zone Z]`: the validator's R-RT-1 checks run before anything is written. Adding a `to` that is already there is refused and points at `route rm`.
  - `route rm NET`: removes the route with that `to`. A `to` that isn't there is an error that lists the routes that are.
  - Every change goes through the edit path: plan, apply, confirm, and `--check`. Under HA it is a dmzd.yml change, so it syncs to the peer like any other.
- B: leave it to `dmzctl edit`. No code, but the owner has asked for a command.
- C: A, plus `route set NET [--via ...]` to change a route in place. That is more surface for what `rm` then `add` already does.

## Recommendation

A. It is the `addr` pattern applied to the `routes:` keys, and it adds no new config shape.

## Decision

Not decided.

## Actions

- [ ] R-CLI requirement and cli.md rows for `route list|add|rm`.
- [ ] internal/ctl/route with table tests citing it.
