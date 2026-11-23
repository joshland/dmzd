---
id: Q-AI-1
title: "AI assistance: a gateway.yml skill, an MCP server, and how secrets stay away from the model"
status: decided
raised: 2026-11-05
decided: 2026-11-06
decider: owner
blocks: []
spec: []
related: [Q-SEC-1, Q-CFG-5, Q-MIG-2]
superseded_by:
---

# Q-AI-1: AI assistance: a gateway.yml skill, an MCP server, and how secrets stay away from the model

## Question

The owner wants (1) a skill that generates a `gateway.yml` and at least validates it, to speed up setup; (2) an MCP server that talks to dmzd; (3) keys never exposed, with a good way for the user to handle them without leaking them to an AI; (4) the skill also builds documents for Archify (https://github.com/tt-a1i/archify, an agent skill that renders a typed JSON source into an interactive HTML diagram).

## Options

- A: skill + `dmz-mcp` (a stdio MCP server, a separate small binary) + `dmzctl secret` + `dmzctl diagram`. The server validates, renders and diagrams locally (no network), and reaches dmzd through its API with a scoped token. Secrets are never read, printed or accepted: the config only holds `*_file` paths; the user creates the files with `dmzctl secret` on a terminal.
- B: the same, but the MCP server is a mode of `dmzd` (`dmzd mcp`). Cost: the daemon runs as root; the AI-facing process should not.
- C: skill only; the model runs `dmzctl` itself. Cost: no protection against the model reading secret files or tokens.

## Recommendation

A. Rules (R-AI-1..):
1. The MCP process runs as the user, never root. Its token is a **plan-scope** token by default (cannot apply); `--allow-apply` plus an `apply`-scope token file are both needed to apply, and applying needs the plan hash of a prior plan (the rollback timer of Q-APPLY-2 stays).
2. The token, the certificate pin and the socket path live in a config file (mode 0600) the user edits; the model never sees them: no tool returns them, no resource lists them, and every result and error goes through one redaction filter (WireGuard keys, PEM blocks, bearer and dmzd tokens, values under password/secret/key/token names).
3. Inputs are screened: a tool call carrying a secret-looking value is refused with a message that names the field, not the value.
4. `dmzctl secret generate|set|check`: `generate` writes random material to a 0600 file and prints only the path; `set` reads from a terminal with no echo and refuses a pipe; `check` lists the `*_file` paths a config needs and whether each exists, with its mode and size (never a hash or a byte of content).
5. The skill never asks the user to paste a secret, never reads a secret file, and tells the user to run the `dmzctl secret` command themselves (`! dmzctl secret set ...` in Claude Code). A `permissions.deny` snippet for secret paths ships with it.
6. `dmzctl diagram FILE --format archify` writes an Archify architecture JSON (`schema_version: 1`, `diagram_type: architecture`) from the validated model: addresses, zones, policy and routes, never a secret.

## Decision

Owner (2026-11-06): "q-ai-1 is approved." Option A as built: skill + `dmz-mcp` (user process, plan-scope token) + `dmzctl secret` + `dmzctl diagram`.

## Actions

- [ ] docs/dev/design/ai-skill-mcp.md (the contracts), `internal/diagram`, `dmzctl diagram`, `dmzctl secret`, `dmz-mcp`, the skill under `skills/dmzd-gateway/`, tests for the redaction filter and the input screen.
