---
id: Q-AI-2
title: "dmz-mcp packet capture: where it runs, which scope it needs, what it may see"
status: decided
raised: 2026-11-30
decided: 2026-11-30
decider: owner
blocks: [R-AI-12]
spec: [docs/spec/ai.md]
related: [Q-AI-1, R-NAT-8, R-NAT-9, R-NAT-10]
superseded_by:
---

# Q-AI-2: dmz-mcp packet capture: where it runs, which scope it needs, what it may see

Decision: A: a new narrow `capture` scope; capture runs in dmzd from typed fields only, one at a time, audited, headers only.

## Question

Owner, 2026-11-30: "We should add a new dmz-mcp capability - limited range targetted packet capture.  Add it to next-next. MCP should hint towards things like missing NAT as we recently saw." The case is [report-84](../../bug_reports/report-84.md): a LAN source left the WAN without NAT, and only a capture on both sides showed it. Which scope may start a capture, and what may the result hold?

## Context

A capture sees other people's traffic, so it is not a read operation. dmz-mcp runs as the user with a plan token (R-AI-1) and has no root. The pure part (typed filter to a bounded `tcpdump` argv, a parser, an analyser that produces findings) is built in `internal/capture` and needs no decision; the wiring (API route, scope, MCP tool, audit) does.

## Options

- A: new narrow scope `capture` (above `read`, not included in `plan`, included in `admin`), a route `POST /v1/capture`, a tool `dmz_capture`. Cost: one more scope to explain, a token the assistant must be given on purpose.
- B: reuse `apply`. Cost: a capture token could also apply a configuration.
- C: reuse `admin`. Cost: the same, and it also reads the audit log and the token list.
- D: only `dmzctl capture` over ssh as root, no MCP tool; the admin pastes the result. Cost: loses the point (the model asks, the box answers).

## Recommendation

A. Rules:
1. **Where.** The capture runs in dmzd on the box (root, `tcpdump` without a shell); the client sends typed fields, never a tcpdump expression. dmz-mcp only forwards them.
2. **Typed filter** (`internal/capture`): interface from the list of the configured interfaces (anything else refused); at most 4 hosts and 4 ports; protocol tcp, udp, icmp, icmp6 or any; direction in, out or both; `max_packets` at most 500 (default 100); `max_seconds` at most 30 (default 10); snap length at most 128 (default 96); no payload: the argv never has `-x`, `-X` or `-w`. A value above a cap is refused, not clamped. The filter must name at least a host or a port, so a capture is always targeted.
3. **Scope.** The dedicated `capture` scope of option A; `dmz-mcp setup` never creates it (as for apply, an explicit flag `--allow-capture` and a warning); dmz-mcp offers `dmz_capture` only when a capture token is configured.
4. **Result.** A summary, never a pcap: per packet time, interface, protocol, source, destination, ports, TCP flags and length, at most the first 100 packets, plus the findings. Payload is not captured. Addresses are returned as seen (the admin asked for those hosts); the result passes the redaction of R-AI-2.
5. **Audit and limit.** One audit line per capture (token name, interface, hosts, ports, protocol, caps, packets seen, findings ids), R-SEC-37; one capture at a time (a second answers 429); the process is killed at `max_seconds` plus 2 s.
6. **Hints.** The findings (built, `internal/capture`): `missing-nat` (a private source leaves the WAN: R-NAT-8 to R-NAT-10, `dmzctl conn nat-heal`, `dmzctl doctor`), `not-forwarded` (seen on the LAN, never on the WAN: a filter drop or a route), `no-reply` (out, nothing back: upstream or the far end), `rst-storm`, `icmp-unreachable`.
7. **Deviation from the request of the row:** the argv has no `-q`, because `-q` drops the TCP flags the RST finding needs; headers only is kept by the snap length.

## Decision

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content"

For this record: "q-ai-2: option a". Option A is the recommendation of this record: the `capture` scope, the typed filter, one capture at a time, one audit line each, redaction, and `dmz-mcp setup` creating a capture token only behind `--allow-capture`.

## Actions

- [ ] Owner picks the scope (A recommended).
- [ ] API route, audit line, one-at-a-time lock, `dmz_capture` tool, `dmz-mcp setup --allow-capture`, docs/admin/MCP.md (R-AI-12).
