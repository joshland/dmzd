# report-10: the main ruleset does not accept the API's tcp port on the admin overlay interface

- **Status:** fixed in 1.34.13; rig proof pending the next N11 run (the hand-inserted nft rule, `n11_open_api`, is removed from the block, so N11.link and the pushes now depend on the product's rule)
- **Found:** 2026-11-12, while writing the rig block N11 (A-3, R-HA-31): a peer push and `dmzctl doctor` over the admin overlay between hosta and hostb could not work, found by rendering a config with `admin:` and a peer.
- **Area:** firewall, overlay
- **Requirements:** R-OVL-6 (the admin overlay carries the API, configuration sync, key sync and the peer's alerts)
- **Severity:** medium. Not exploitable; every overlay API use (peer sync, doctor's peer checks, key pull) is filtered by the node's own ruleset once `admin:` is enabled. No example enables `admin:`, so no golden shows it.

## What happens

`adminInputRules` (internal/render/admin.go) renders one input rule per overlay path: `iifname "<underlay>" udp dport <port> accept`, which lets the WireGuard packets in.
Nothing accepts tcp 8443 arriving on the overlay interface (`wgadm-lan`, `wgadm-ha`), so the input chain reaches `jump drop_log` for every API request over the overlay.

## Expected

R-OVL-6: the overlay carries the API. A request to tcp 8443 that arrives on an overlay interface is accepted; nothing else is opened.

## Reproduction

`TestAdminOverlay_ROVL6_APIPortIsAcceptedOnTheOverlay`: render a model with `admin:` and a peer; the main ruleset has no `iifname "wgadm-lan" tcp dport 8443 accept`. The test fails on the old output.

## Where in the code

`internal/render/admin.go`, `adminInputRules`.

## Fix and test

`adminInputRules` adds `iifname "<overlay interface>" tcp dport 8443 accept` after the UDP rule, for every overlay path, bound to the overlay interface only. The same test fails
without it and passes with it; it also asserts that every tcp 8443 accept is bound to a `wgadm-` interface. No golden changes (no example sets `admin:`).

## Related decisions

Q-FEAT-4 (the admin overlay is the pair's control plane), Q-API-1 (R-API-8: the LAN service `api`).
