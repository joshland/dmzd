# report-56: a VIP pair's firewall drops the guard's sync channel from the peer

- **Status:** fixed in 1.40.96 (rig proof pending: a VIP pair's standby guard reports the peer instead of the 10 s timeout)
- **Found:** 2026-11-25, rig-1 (vip-ha) during phases N, K and R (runs 793, 795, 797, 1.40.94), from the journal in Loki: `dmz-drop` lines for tcp 7307
  (the guard's sync port) from the peer on the HA link, about 3000 in two hours, both directions; the standby's guard logged
  `ready: the primary did not become active within 10 s` on every start (11 times), never `the peer is active` or `sync complete` as rig-sa's standby does
- **Area:** firewall, HA
- **Requirements:** R-SEC-8, R-FW-19, R-HA-33
- **Severity:** medium for a VIP pair: the guard learns the peer only over the link-local path, and the standby's guard waits 10 s for the primary on every start

## What happens

Since Q-HA-18 the guard runs in every pair that has a sync key, a VIP pair too (R-HA-33), and talks to the peer at `ha.peer:sync_port`. The input rule that lets
the peer reach that port was written only with a shared WAN (the rule predates Q-HA-18, and R-SEC-8's text said "the guard sync port with a shared WAN").
The schema-2 configs of phases N, K and R name a sync key, so the guard ran and its frames were dropped; the core phases use configs without one, so the
guard did not run and nothing was dropped.

## Expected

R-HA-33: the guard of a VIP pair reaches its peer. R-SEC-8: the peer reaches what HA needs, matched on the HA interface and the peer address.

## Fix and test

The input rule `iifname <ha> ip saddr <peer> tcp dport <sync_port> accept` is written for every pair with `ha.sync_key_file` (the guard refuses to start
without one). `TestHA_RFW19_PeerRules` and `TestSEC_RSEC8_HAPeerReachesOnlyWhatHANeeds` now expect it for gateway-ha-vpn and gateway-ha-6in4 (both fail on
1.40.95). Goldens: one line in `nftables.nft` of gateway-bird-ha, gateway-ha-6in4 and gateway-ha-vpn, written by `make golden-update`; `nft -c` accepts all
three. The R-SW-2 output rule (guard sync never leaves on the WAN) stays shared-WAN only: a VIP pair's WAN is not shared with the peer's.

## Related decisions

Q-HA-18; R-SEC-8 text updated.
