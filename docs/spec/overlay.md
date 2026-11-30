# The admin overlay (R-OVL)

A WireGuard network between the two nodes of a pair, for the operators and the API (`admin:`, schema v2; Q-FEAT-4). It is a different overlay from `wgha0`, the
link-local HA overlay (R-SW-36 to 40 in [shared-wan-lease.md](shared-wan-lease.md), and [../design/overlay-dependencies.md](../dev/design/overlay-dependencies.md)), and no HA decision waits for either.
The staging is [../design/overlay-api-v2.md](../dev/design/overlay-api-v2.md) (S1). Code: `internal/model/admin.go`, `internal/validate/admin.go`, `internal/render/admin.go`.

**R-OVL-1** (built; TestCheckAdmin) The `admin:` section shall exist only in schema v2 and take the keys `enabled`, `port`, `prefix` (a unique-local /64 for the pair), `paths` (`lan`, `ha`; `ha` needs `ha.enabled`) and `peer` (`public_key`, `endpoints`, `api_port`, `api_token_file`, `api_cert_sha256`); any other key, or a malformed key or fingerprint, is refused. A block with keys but without `enabled` (absent or null) is refused, and `enabled: false` with keys warns (R-VAL-454).

**R-OVL-2** (built; TestAdminOverlay_Render) Rendering shall give one WireGuard interface per path (`wgadm-lan` on the overlay port, `wgadm-ha` on port+1) with its private key in `/etc/dmz/admin/<iface>.key`, an address in a /112 of the pair's /64 by node role (the primary `::1`, the secondary `::2`; the second path in the next /112), and the peer's endpoint and public key when a peer is configured.

**R-OVL-3** (built; TestAdminOverlay_NoPeerStillRendersTheInterface) A node with no peer configured shall still get the interface, so that its public key can be read and exchanged.

**R-OVL-4** (built; TestAdminOverlay_NeverFiltered) The overlay's UDP port shall be accepted in the hold ruleset and the main ruleset ahead of user rules, so that no rule can cut the way to the node (like the management device, Q-APPLY-6).

**R-OVL-6** (built; TestOverlay_ROVL6_HASignalsStayNative; design rule of Q-FEAT-4) The admin overlay shall carry the API, configuration sync, key sync and the peer's alerts, and never the HA signals: VRRP, conntrackd, the heartbeat and the lease stay native on the HA link and the LAN, because an overlay hides which physical path failed and a lost WireGuard handshake can block data for about 5 s, longer than the lease. (Q-HA-17 puts Kea HA and conntrackd on the separate link-local overlay `wgha0`, not on this one.)

**R-OVL-5** (not built) A pairing command (`dmzctl admin`: one node issues a request, the other approves, in the enrolment format) exchanges the keys once; today the peer's public key and endpoints are written into `admin.peer` by hand. Q-FEAT-4 also asked for the admin network to be a tunnel role of the existing VPN module, enrolling an admin laptop on each node, and for the overlay to serve as an out-of-band route; none of that is built (the overlay is its own `admin:` section). The overlay has not run on the rig (docs/ci/TEST-STREAMLINING-NOTES.md, item 8).
