---
id: Q-API-1
title: "How does a remote client (the Terraform provider, the MCP, a person with a token) reach the API?"
status: decided
raised: 2026-11-11
decided: 2026-11-12
decider: owner
blocks: []
spec: [docs/spec/api.md R-API-3]
related: [Q-REMOTE-1, Q-APPLY-10]
superseded_by:
---

# Q-API-1: How does a remote client reach the API?

## Question

`dmzd serve --listen IP:PORT` starts the TLS listener (R-API-3), and the Terraform provider takes `endpoint = "https://IP:PORT"`. But nothing in the rendered firewall opens that port: the input chains accept only the services of `wan_to_local` (`icmp`, `ssh`) and `lan_to_local` (`dhcp`, `dns`, `icmp`, `ssh`), and no renderer file names an API port (a search of `internal/render` for the listener port finds nothing). So a provider or an MCP on another machine cannot reach the listener of a box whose ruleset dmzd rendered, except over the HA link or an overlay that has its own rule. Found while writing the single-node Terraform rig test (2026-11-11): the test runs Terraform on the box over the unix socket, because no network path exists from clic (WAN side) or from a LAN client.

## Options

- A. A new service `api` in `lan_to_local` (never in `wan_to_local`): the rule is rendered only when it is listed, only for the LAN interfaces, for the port of `dmzd serve --listen`. Off by default, so no existing golden changes. The listener address stays the LAN address; R-API-3's gap (the address is not checked against the WAN) is closed by the same change.
- B. The provider and the MCP gain an SSH transport through the forced-command proxy (Q-REMOTE-1, `dmzd proxy`): no listener and no rule; the scope is the key's. ssh is already a service.
- C. Both: A for a LAN operator or a pipeline runner, B for anything that comes in over ssh.
- D. Neither: the API stays on the unix socket and the HA link; remote use is `dmzctl --host` only. The provider's `https://` endpoint is then for overlays that have their own rule.

## Recommendation

C, built in two steps: A first (a small renderer change with its own golden-free test, since it is off by default), then B. Until then the Terraform test runs on the box over the socket.

## Decision

Owner (2026-11-12), verbatim: "q-api-1: let's use option a for now"

Option A: a new service `api` in `lan_to_local` (never in `wan_to_local`), rendered only when listed, for the LAN interfaces, for the port of `dmzd serve --listen`; off by default, so no existing golden changes. B (an SSH transport) is not decided against; "for now" leaves it for later, as the recommendation's second step.

## Actions

- [x] The owner chose A (2026-11-12).
- [x] Built in 1.34.6 (R-API-8): the `api` service for `lan_to_local` and `to_local`, refused for `wan_to_local`; the rule on tcp 8443 (the owner accepted the port, 2026-11-12); schema and golden-error edits made at the owner's request; tests `TestAPI_RAPI8_ServiceOpensThePortOnTheLanOnly`, `TestVal_RAPI8_ApiServiceIsLanOnly`.
- [x] Built in 1.34.19: owner, 2026-11-13, verbatim: "8. refuse wan address, allow other ports". `--listen` refuses a WAN-side address; ports other than 8443 are allowed (tests `TestListen_RAPI8_...`).
- [ ] Left: a rig block that reaches the listener from a LAN client; moving the Terraform blocks off the box (the `tf-*` blocks to `clic`).
