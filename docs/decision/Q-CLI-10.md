---
id: Q-CLI-10
title: "dmzctl status when a tool is missing"
status: open
raised: 2026-10-27
decided:
decider: owner
blocks: []
spec: [docs/spec/13-cli.md R-CLI-18]
related: []
superseded_by:
---

# Q-CLI-10: dmzctl status when a tool is missing

## Question

R-CLI-18 says `dmzctl status` always exits 0; an invalid config does not fail it. What when a tool it reads from is not installed or not allowed to run
(`ip`, `systemctl`, `wg`, `conntrack`)?

## Context

`status` is the command an operator runs on a box that is half broken. The formula runs each tool through a helper that raises `<cmd>: command not
found (is the package installed?)`; `status` does not catch it, so the whole command stops with `dmzctl: ip: command not found ...` and exit 1, and prints
nothing of what it could have shown. That contradicts the "exit 0 always" sentence, which was written for the config case only. The Go version prints
what it can: the links section stays empty and the units read `unknown`.

## Options

- **Show what can be shown** (Go today): a missing or failing tool gives `unknown` or an empty section, one line says which tool, exit 0.
- **As the formula**: stop at the first missing tool, `dmzctl: <cmd>: command not found (is the package installed?)`, exit 1.

## Recommendation

Show what can be shown, with one `! <tool> not available: <reason>` line per missing tool at the top, exit 0 (the line is what the operator needs when a
status screen is half empty).

## Decision

Not decided.

## Actions

- [ ] Decide; then align `internal/ctl/status` and R-CLI-18 (add the `! <tool> not available` line if chosen)
