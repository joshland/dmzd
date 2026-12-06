---
id: Q-CLI-10
title: "dmzctl status when a tool is missing"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-18]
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

Owner (2026-10-27), verbatim: "1. yes"

`dmzctl status` shows what can be shown. A tool that cannot be run (not installed, timed out) leaves its part of the screen empty or `unknown`, and one `! <tool> not available: <reason>` line per tool at the top says which; exit 0.

## Actions

- [x] `internal/ctl/status`: the lines at the top; `TestStatus_MissingFileAndTools`
- [x] (void: the formula is deprecated, owner 2026-11-09) R-CLI-18 in the formula's spec text (the formula stops at the first missing tool; deviation row added here)
