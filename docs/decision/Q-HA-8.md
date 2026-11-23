---
id: Q-HA-8
title: "How are WireGuard keys kept equal between the HA nodes?"
status: decided
raised: 2026-11-02
decided: 2026-11-02
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/08-vpn.md]
related: [Q-HA-3, Q-HA-6, Q-HA-7]
superseded_by:
---

# Q-HA-8: How are WireGuard keys kept equal between the HA nodes?

## Question

Q-HA-3 (2026-10-27) decided that dmzd syncs tunnel keys over the HA channel. Since then the only transfer built is the one-time pull of `dmzctl bootstrap --join`
(Q-CLI-13). Key rotation on an HA node is manual (`dmzctl vpn key --force`, then copy the key directory by hand). Which keys must sync automatically, and which
stay manual?

## Context

WireGuard carries three kinds of tunnel in dmzd, and they differ in who is on the other end:

- the **node keys**: the admin overlay (Q-FEAT-4), the WireGuard links between the two nodes themselves (`wgadm-*`), which the nodes use to talk to each other;
- the **site-to-site tunnels** (`vpn.remote`, Q-HA-6): the peer is another site's gateway;
- the **road-warrior tunnels** (`wgr0`, Q-HA-7): the peers are client devices.

Both HA nodes must carry the same private key for a site or road-warrior tunnel (R-VPN-14): either node can hold the VIP, and the remote peer must see one server
identity throughout a failover. A key that differs between the nodes breaks the tunnel on the first failover.

## Options

- A: keep every key manual (the status quo, Q-HA-3's "by hand" reading).
- B: sync every key automatically, the node keys included.
- C: sync the site-to-site and road-warrior keys automatically between the HA nodes; keep the node keys manual.

## Recommendation

C. The node keys are what secures the nodes' own channel to each other. Rotating them automatically would mean the sync itself depends on the key being rotated,
so they stay under the operator's hand for now.

## Decision

Owner (2026-11-02), verbatim: "Wireguard is how the nodes securely communicate to each other. Wireguard is also used for s2s and road warriors. node sync keys should
probably remain manually rotated for the timebeing. s2s and RoadWarriors should be synced automatically between the HA nodes."

So: option C. The node keys (the overlay keys between the nodes) stay manually rotated for now. The site-to-site and road-warrior tunnel keys sync automatically between
the HA nodes. This refines Q-HA-3: its "dmzd syncs tunnel keys over the HA channel" now means the s2s and road-warrior keys only.

## Implementation choices (dmzd's design, not decided by the owner)

These follow from the decision and the existing design (docs/dev/design/overlay-api-v2.md S2b, Q-HA-3). Each is open to the owner's change.

- **Channel:** the admin overlay's pinned, authenticated API (`PeerClient`, S2b), not the HA guard's HMAC channel. The guard's channel is signed but not encrypted, and it
  would carry private keys in clear. The overlay is WireGuard, as the owner's words say.
- **Direction:** the backup pulls the primary's keys. The primary creates new keys on its first apply; the backup adopts them.
- **Conflicts:** a backup that already holds a different key for a tunnel is not overwritten silently. It refuses the sync, raises an alert, and keeps the old key until the
  operator decides (the same rule as `bootstrap --join`, without `--replace-keys`).
- **Rotation of a site or road-warrior key:** done once on the primary (`dmzctl vpn key`), then the backup pulls it, like any other change.

## Actions

- [x] (1.28.0) dmzd: an API endpoint on the primary that returns the s2s and road-warrior tunnel keys (private and public) to the backup, over the pinned overlay, with an
      apply-scope token. Spec it in overlay-api-v2.md S2b.
- [x] (1.28.0) dmzd: the backup pulls and writes the keys (mode 0600, root-owned) and reloads the tunnel; a mismatch raises the alert of the conflict rule above.
- [x] (1.28.0, changed: no timer; the primary notifies after a confirmed change, the backup pulls at its API start and on request) dmzd: the sync runs after each apply on the primary and on a timer on the backup; it is off when the admin overlay is off, and then the old manual path stays.
- [ ] (unit tests done, 1.28.0; the rig phase is open) Tests: unit tests for the conflict rule and the pull; a rig phase in the integration mesh (tests/rig/mesh.py) that rotates one s2s key on the primary and
      checks the backup's handshake after a failover.
- [x] docs/dev/DEVIATIONS.md row when it lands (a dmzd-only behaviour).
