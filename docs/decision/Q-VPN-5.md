---
id: Q-VPN-5
title: "Both ends of an IPsec tunnel initiate: keep two IKE SAs, or make one?"
status: decided
raised: 2026-12-10
decided: 2026-12-10
decider: owner
blocks: []
spec: [docs/spec/ipsec.md]
related: [Q-VPN-2, Q-VPN-3]
superseded_by:
kind: spec
---

# Q-VPN-5: Both ends of an IPsec tunnel initiate: keep two IKE SAs, or make one?

Decision: C, one end initiates (`initiate: false` on the answering end; R-IPSEC-26).

## Question

dmzd renders `start_action = start` and `close_action = start` on both ends of a site-to-site tunnel (internal/render/testdata/ipsec-single,
R-IPSEC-5). When both ends are dmzd, both initiate at once and strongSwan keeps two IKE SAs, each with a child SA (rig run 1513, phase IP:
`IP.S2S.sa` shows 2 ESTABLISHED, `IP.REKEY.one-sa` "2 IKE SA(s) after the rekeys"). Traffic is fine (0 of 3000 pings lost over two rekeys); the
cost is twice the rekeys, DPD and state, and a status that lists the tunnel twice. The duplicate is a race: run 1523 had one IKE SA after the rekeys. No requirement says how many IKE SAs a tunnel has.

## Options

- **A. Keep both ends initiating; accept the duplicate.** Nothing to build; the rig check becomes "at least one". Fastest recovery when either end
  restarts; double the state.
- **B. `unique = replace` on both ends.** A new IKE SA from the same peer identity replaces the old one. strongSwan documents a race when both
  ends initiate at once (each may delete the other's new SA, then `close_action = start` brings one back): usually one SA within seconds.
- **C. One end initiates, the other answers (`start_action = trap` on the answering end).** One IKE SA by construction. Needs a rule for which end
  initiates (a per-tunnel `initiate: true|false`, or the lower WAN address initiates), and an answering end depends on the other end to come up.

## Recommendation

C with a per-tunnel key, default `initiate: true` (today's behaviour), so a pair of dmzd sites sets it false on one side; B as well, so a
duplicate after a race goes away. A third-party peer (most of them initiate) keeps working unchanged.

## Decision

The owner, 2026-12-10: "q-vpn-5: option c since we don't have a better alternative"

Option C: a per-tunnel `initiate` key, default `true` (today's behaviour); an answering end renders `start_action`, `dpd_action` and `close_action` as `trap`. B (`unique = replace`) was the recommended companion and was not chosen at first; the owner then asked for it as a setting (2026-12-10: "yeah, there should be a setting for unique=replace"): R-IPSEC-27, a per-tunnel `unique`, default `no`. The rig's pair initiates and hostc answers, so IP.REKEY.one-sa now fails on more than one IKE SA. Rig run 1555: one IKE SA after the rekeys, and both failovers renegotiated from the pair's new MASTER.

## Actions

- [x] R-IPSEC-26, the schema key `initiate`, validation, the renderer (no golden changes: the default renders as before), the admin guide (docs/admin/IPSEC.md) and the rig check IP.REKEY.one-sa.
