# The skill, the MCP server and secrets (Q-AI-1)

Requirement ids `R-AI-n`; the requirements are in [../spec/ai.md](../../spec/ai.md), and this page keeps the detail behind them (tool list, redaction patterns, the diagram's shape). Everything is local-first: validating, rendering and diagramming need no running dmzd.

## Pieces

| Piece | Where | What |
|---|---|---|
| `dmzctl diagram FILE [--format archify] [--out F]` | `internal/diagram`, `internal/ctl/diagram` | typed model to Archify architecture JSON (R-AI-6) |
| `dmzctl secret generate PATH [--kind hex\|wg\|token] [--bytes N]` / `set PATH` / `check [FILE]` | `internal/ctl/secret` | create and inspect `*_file` secrets without the model seeing them (R-AI-4) |
| `dmz-mcp` | `cmd/dmz-mcp`, `internal/mcp` | stdio MCP server (JSON-RPC 2.0, protocol 2025-06-18), stdlib only |
| the skill | `skills/dmzd-gateway/` | interview, write `gateway.yml` (schema v2), validate, diagram, secrets guidance |

## R-AI-4 `dmzctl secret`

- `generate PATH`: refuses an existing file unless `--force`; creates the file `0600` (parent `0700` when it creates it); writes random bytes from `crypto/rand` in the kind's format (`hex` 32 bytes by default, `wg` a WireGuard private key, `token` URL-safe base64); prints `created PATH (0600, N bytes)` and nothing of the content.
- `set PATH`: reads a value from the controlling terminal without echo, twice; **refuses when stdin or stdout is not a terminal** (so a pipe or a model-driven shell cannot supply or capture it); writes `0600`; prints only path, mode and size.
- `check [FILE]`: loads the config (default `$DMZ_CONFIG`/`/etc/dmz/gateway.yml`), lists every `*_file` path it references with its purpose (`ha.auth_pass_file`, `wan.ipv6.tunnel.update.password_file`, `routing...key_file`, `ha.sync_key_file`, ...) and per file: `missing` / `ok` / `bad-mode 0644` / `empty`, size, owner. Never a hash, never content. Exit 1 when any is missing or too open (Q-SEC-1: no group/other bits).
- The list of secret-file keys is one table in code (`internal/secretfiles`) used by `check`, by the MCP `dmz_secrets_check` tool and by the redaction filter's name list.

## R-AI-6 `dmzctl diagram`

Input: a validated document (the same loader and validator as `dmzctl validate`; errors are printed and exit 1). Output: JSON valid against Archify's `architecture.schema.json` (checked in tests by structure: unique ids matching `^[a-zA-Z][a-zA-Z0-9_-]*$`, every connection endpoint exists, types in `frontend|backend|database|cloud|security|messagebus|external`, boundary `wraps` exist).
- `meta`: `title` = hostname, `subtitle` = topology (`single`, `vip-ha`, `shared-ha`), `output` = `<hostname>.architecture.html`, `animation: trace`.
- `layout: {mode: grid, cols: N}` and `row`/`col` per component (no coordinates).
- components: `internet` (external), `isp`/broker `tunnel` (cloud) when an IPv6 tunnel exists, one `security` node per firewall (two under HA, with a `messagebus` HA link and a `security-group` boundary), one `backend` per LAN zone (sublabel: its CIDR, DHCP range, DNS on/off), one `external` per route destination ("remote 10.77.0.0/16 via 172.16.77.1"), a `security` OSPF/BIRD node when `routing`/`bird` exists, VPN tunnels and peers.
- connections: WAN uplink, LAN links, `variant: dashed` for HA/VRRP, `emphasis` for the default path; labels carry NAT/forward facts (`DNAT :443 -> 10.20.0.10`, `SNAT 10.20.0.20 -> 203.0.113.2`, `OSPF area 0`).
- `cards`: Addressing, Firewall policy, Services, Routing: short facts. **No secret, no `*_file` content, no token** (a test greps the output for the fixture's secret strings and for key-looking values).

## R-AI-1..3 The MCP server

Config `~/.config/dmz/mcp.json` (or `$DMZ_MCP_CONFIG`), mode 0600 enforced at start:
```json
{"url": "https://fw.example:8443", "socket": "", "cert_sha256": "…", "token_file": "~/.config/dmz/plan.token", "apply_token_file": "", "allow_apply": false}
```
The values stay in the process; they are never in a tool result, a log line (logs go to stderr, redacted) or an error.

Tools (read-only unless noted; every result passes `Redact`):
- `dmz_validate {config|path}`: local validator; returns the error list.
- `dmz_render {config|path}`: local render; returns the file list with sizes and the plan hash, not file contents of secret-bearing files.
- `dmz_diagram {config|path}`: Archify JSON text.
- `dmz_features {config|path}` (R-AI-7): the features the config uses and does not use (`configured`, `not_configured`, `declined`) with a suggestion for each unused high or medium weight feature; advice only, no secret, path or address. Table: `internal/features`. CLI: `dmzctl features [FILE] [--json]`.
- `dmz_secrets_check {config|path}`: what `dmzctl secret check` says, local files only; plus the exact commands for the user to run.
- `dmz_status`, `dmz_get_config`, `dmz_plan {config}`: dmzd API (`GET /v1/status`, `GET /v1/config`, `POST /v1/plan`); scope `plan`.
- `dmz_apply {plan_hash}`, `dmz_confirm`, `dmz_rollback`: only when `allow_apply` is true and an apply token is configured; `apply` refuses a hash that is not the one of the last `dmz_plan` in this session.

`Redact(s)`: replaces with `[redacted]` PEM blocks, WireGuard keys (`[A-Za-z0-9+/]{43}=`), `Bearer <token>`, dmzd tokens (the prefix of `dmzd token create`), the value after `password|secret|key|token|psk` keys in YAML/JSON text, and any configured token or pin string verbatim.
`ScreenInput(s)`: the same patterns on tool arguments; a hit returns an error naming the argument, never the value.

## The skill

`skills/dmzd-gateway/SKILL.md` + `references/` (topology templates from `examples/`, a key cheat sheet, the secrets rules) + `scripts/validate.sh`. Flow: ask topology and facts (NIC MACs, WAN, LAN zones, DHCP/DNS, forwards, routes, routing), write the file, run `dmzctl validate` (or the MCP `dmz_validate`), fix until clean, run `dmzctl secret check`, hand the user the commands for the secrets, and on request produce the Archify source with `dmzctl diagram` and tell them to render it with the Archify skill. It must not read secret paths, must not accept pasted secrets, and ships a `permissions.deny` snippet.
