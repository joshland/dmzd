---
id: Q-FW-8
title: "Traffic accounting for the site tunnels"
status: decided
raised: 2026-11-03
decided: 2026-11-03
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md, formula:docs/spec/08-vpn.md]
related: [Q-FW-7]
superseded_by:
---

# Q-FW-8: Traffic accounting for the site tunnels

## Question

The site-to-site tunnels should be accounted for (bytes and packets per tunnel), and the accounting exported with the Prometheus exporter. The VPN policy's rule
counters (R-VPN-15) are anonymous and sit behind the established-traffic accept, so they count only connection setup: the bulk of an iperf run moved 16 to 23 GB
per flow and the rule counters showed about 1 MB (run 79, phase F). The question is what to count, and how.

## Context

The forward chain accepts `ct state established,related` before it jumps to the per-tunnel policy chains. A packet of an established flow never reaches a policy
rule, so the rule counters miss it. The exporter reads named nftables counters (`dmz_nft_counter_*`). The formula's ruleset has no per-tunnel counters, so an
always-on change would alter its goldens.

## Options

- A: per-tunnel named counters, one per direction, on the forward path before the established accept. Opt-in with `performance.tunnel_counters` (default off), so
  the formula's goldens are unchanged.
- B: count the policy rules' bytes from the ruleset and export them, without changing the forward path. Misses the established traffic, so it does not answer the question.
- C: always on. Changes every golden with a tunnel.

## Recommendation

A.

## Decision

Owner (2026-11-03), verbatim: "Accounting: per-tunnel counters"

So: option A. `performance.tunnel_counters: true` gives each tunnel two named counters, `tun_<tunnel>_out` (this site's LANs into the tunnel) and `tun_<tunnel>_in`
(back out of it). They are declared in the table and placed before the established accept, so every packet is counted. The exporter already reads them as
`dmz_nft_counter_packets_total` and `dmz_nft_counter_bytes_total` with `name="tun_..."`. dmzd only: the formula has no such option, so the difference goes in
docs/dev/DEVIATIONS.md.

## Actions

- [x] Model, validation (boolean, in `performance`), rendering (counters and forward rules), tests (`internal/render/tunnelcounters_test.go`; the differential test
      passes because the field is omitted when false).
- [x] The mesh configs turn it on; phases F and G read the counters before and after the traffic.
- [x] docs/dev/DEVIATIONS.md row.
- [ ] Rig: phase F's accounting check (hostc counts the traffic, MB not KB) on the next run.
