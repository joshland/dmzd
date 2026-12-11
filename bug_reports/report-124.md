# report-124: an IPsec tunnel whose peer is away for more than about three minutes stays down

**Status:** fixed in 2.1.69 (local bed; rig run 1558: phase IP 26/26 with the new rendering, one IKE SA after the rekeys, 0 of 3000 pings lost, both failovers renegotiated)
**Found:** 2026-12-10, reading strongSwan 6.1's swanctl.conf(5) while building R-IPSEC-26 (owner: "Is it possible to make any backoff for initiation when we have failure?")
**Area:** internal/render (swanctl.conf, charon settings)
**Requirements:** R-IPSEC-28 (new), R-IPSEC-5
**Severity:** high: a site-to-site tunnel stays down after an outage of its peer until someone reloads strongswan; nothing retries

## What happens

dmzd renders `start_action = start`, `dpd_action = restart` and `close_action = start`, and no `keyingtries`. strongSwan's default is
`keyingtries = 1`: one retransmission sequence (5 retransmits after 4 s, growing by 1.8 each time: about 165 s in all), then the initiation is given
up. A tunnel loaded while its peer is unreachable, or restarted by DPD while the peer is still away, therefore stays down once the peer has been
gone for more than about 165 s. Nothing starts it again: the IKE SA is gone, so there is no DPD, and `close_action` only acts on a close by the peer.

A second path to the same state: a peer whose charon runs without the connection loaded (the moment between `restart strongswan` and
`swanctl --load-all` in an apply) answers `NO_PROPOSAL_CHOSEN`, a permanent error that ends the initiation whatever `keyingtries` says. Found in
the local bed once the answering end of R-IPSEC-26 no longer started the tunnel itself and hid it.

## Expected

An initiating end keeps trying until the tunnel is up (R-IPSEC-28), backing off so that a dead peer gets little traffic.

## Reproduction

tests/ipsec/bed-dmzd.sh, two blocks. "The peer is away for several retransmission sequences": firewall b drops IKE, closes the tunnel, and lets
IKE through again after several sequences (the bed shortens the timeouts). "A start that failed for good": b unloads its connection and closes the
tunnel; a's new start gets `NO_PROPOSAL_CHOSEN`; b loads the connection again. With the old rendering (no `keyingtries`, `start_action = start`)
both blocks fail; with the new one both pass.

## Fix and test

An initiating end renders `keyingtries = 0` (a new sequence after each one, until the connection is up or fails with a permanent error) and
`start_action = trap|start` (it starts at once and keeps a trap policy, so the next packet starts the tunnel after a permanent error); charon
gets `retransmit_jitter = 20`, so two ends retrying the same tunnel do not stay in step. Within a sequence the timeouts still grow (4, 7, 13, 23,
42, 76 s); the answering end of R-IPSEC-26 keeps strongSwan's default, its trap policy starts the tunnel again on traffic.
Tests: TestIPsec_RIPSEC28_InitiatorNeverGivesUp (fails on the old output), tests/ipsec/bed-dmzd.sh. Goldens: the swanctl.conf and zz-dmzd.conf of
the three IPsec examples and the three render testdata cases (docs/dev/GOLDEN-CHANGES.md).

## Related decisions

Q-VPN-5 (one end initiates, R-IPSEC-26).
