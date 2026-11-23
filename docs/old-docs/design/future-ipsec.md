# Future architecture: IPsec (site-to-site first, in VPN namespaces)

Status: a direction, not a plan and not built. Nothing here is a requirement yet: no `R-` id covers IPsec, and the formula has none. Before any code, raise the decision
records listed under "Decisions to raise" (CLAUDE.md, Questions for the owner); the result differs from the frozen formula, so it also gets rows in
[../DEVIATIONS.md](../../dev/DEVIATIONS.md). Related: spec 08 (VPN, R-VPN-8 and R-VPN-10 for the namespaces), Q-FW-4 (`vpn explain`), Q-HA-9 and the overlay (WireGuard
inside dmzd), [future-dmzd-keepalive.md](future-dmzd-keepalive.md) (HA engine), [../OBSERVABILITY.md](../../admin/OBSERVABILITY.md).

dmzd's VPN is WireGuard only today. This page records the discussion of 2026-11-04/05 about adding IPsec, and a prospective test plan.

## Why IPsec

- Much third-party gear speaks only IPsec: cloud gateways, vendor firewalls, Meraki and similar sites. WireGuard cannot reach them.
- Road-warrior clients that must not install an app (Windows, macOS, iOS and Android have a native IKEv2 client).
- WireGuard stays the default for everything dmzd controls on both ends.

## Options on Linux

| Option | What it is | Fit |
|---|---|---|
| **strongSwan** (swanctl, charon, VICI) | IKEv2, certificates, EAP, a policy engine, a stable VICI socket for programmatic control, a `swanctl.conf` that is easy to render. | Chosen direction |
| **Libreswan** | IKEv1 and IKEv2, the RHEL default, `ipsec.conf`. Good for site-to-site, less polished for remote access. | Second choice; supporting both doubles the render and test work |
| **Kernel XFRM (`ip xfrm`)** | The data plane both daemons program. | An implementation detail, not an offering |
| **Racoon / ipsec-tools** | Unmaintained. | Skip |
| **BIRD or FRR over IPsec** | Not an IPsec stack; routing over the tunnel. dmzd already has BIRD. | Optional layer on top |

Two ways to use IPsec: **policy-based** (traffic selectors in the root namespace; classic, picky, does not isolate well) and **route-based** (an XFRM interface with an
`if_id`, or VTI: the tunnel is an interface, so the firewall, routing and BIRD treat it like `wg0`). dmzd uses **route-based** only.

## The offering

1. **Site-to-site (first).** IKEv2, PSK or certificates, one entry per peer, an interface `xfrm-<name>`. The same `permit <cidr>` policy, the same `vpn explain`, the
   same nft rules as WireGuard tunnels.
2. **Remote access (later, larger).** IKEv2 with certificates or EAP and a virtual IP pool for native clients. Needs a CA story. Lower priority, because WireGuard already
   serves clients that can install something.

### Config (schema v2, a sketch, not a decision)

    vpn:
      ipsec:
        tunnels:
          - name: hq
            namespace: vpn-hq            # optional; default is the tunnel's own namespace
            peer: 198.51.100.10
            local_id: fw.example.org
            auth: {psk_file: /etc/dmz/ipsec/hq.psk}     # or {cert, key, ca}
            ike: aes256-sha384-ecp384                    # a proposal, validated against an allow list
            esp: aes256gcm16
            local_networks: [10.20.0.0/24]
            peer_networks: [10.99.0.0/24]
            inbound: {default: deny, permit: [...]}      # as for WireGuard (R-VPN-*)

The field names are for discussion. The point is the shape: an `ipsec` list beside WireGuard, the same inbound policy vocabulary, secrets by file path only, never in
`gateway.yml`.

## Namespaces: can the IPsec destination live in its own netns?

Yes, and dmzd already runs its VPNs that way (`dmz-vpn@<namespace>`; `internal/vpnrun` creates the namespace with `ip netns add`, enables forwarding in it and converges
the tunnels from a per-namespace JSON state; tunnels that share a namespace are not forwarded to each other, R-VPN-8). IPsec fits the same pattern.

- **XFRM interfaces move between namespaces.** Create `xfrm-<name>` where the IKE daemon runs (the underlay side), then move it into the target namespace. IKE and ESP stay
  on the underlay; the decrypted traffic appears only inside the namespace. This is the same trick as WireGuard's "socket in one netns, interface in another", and the best
  isolation available.
- **Or run charon inside the namespace** (`ip netns exec`, or a unit with `NetworkNamespacePath=`). It sees only that namespace's interfaces. Cleaner per tenant, but one
  daemon per namespace, its own VICI socket, and a path to the peer from inside the namespace (a veth, plus NAT or a routed address).
- Route-based with `if_id` is what makes this clean. Policy-based IPsec does not separate by namespace.

### Two models

| | 1. Shared charon, decrypted side in the namespace (recommended start) | 2. One charon per namespace |
|---|---|---|
| IKE termination | One daemon on the host, on the WAN | One daemon per namespace |
| Config | One `swanctl.conf` | One per namespace |
| Isolation | Data plane isolated; the IKE daemon and its secrets shared | Full per-tenant separation |
| Cost | Low: reuses the namespace and explain machinery | Units, memory, render and test work, a WAN path per namespace |
| When | Default | Only if tenants must not share an IKE daemon |

The schema is the same for both, so model 2 can be added later without a config change.

### What the apply and runtime need

- The namespace created before the interface is moved; the reverse order on teardown. `internal/vpnrun` already owns creation and forwarding; it learns IPsec tunnels, or a
  sibling unit does.
- `vpn explain` and the nft rules treat `xfrm-<name>` like the WireGuard interface, with the same R-VPN-8 isolation.
- Secrets at mode 0600 in `/etc/dmz/ipsec/`, substituted at install time (the pattern of the VRRP secret), never in rendered text that is world-readable.
- Status and metrics read the SAs over VICI. Metrics for namespaced tunnels are already a known gap ([../OBSERVABILITY.md](../../admin/OBSERVABILITY.md)); this widens it, so close the
  gap for WireGuard in the same step.
- An alert for a tunnel that is down (docs/spec/alerts.md).

## Rendering and packaging

- Rendered from typed models, never string-patched: `swanctl.conf`, a networkd `.netdev` (kind `xfrm`) per tunnel or the `ip link add ... type xfrm` equivalent run by the
  runtime, nftables rules, the per-namespace JSON.
- strongSwan goes in `dmzd-features`; the base package installs it only when a config uses IPsec (as with Kea).
- A proposal allow list: no weak suites by default (no DES/3DES, no MODP below 2048, no SHA-1 unless an explicit override with a warning).

## HA

The hard part; state the limit up front.

- **VIP-HA:** both nodes hold the same identity (shared PSK or certificate). Start **active/passive**: the standby holds no SAs and re-negotiates after failover, with seconds
  of tunnel downtime. SA sync between nodes is not part of the first version.
- **Shared-HA (one ISP address):** harder; the guard decides who holds the WAN and IKE follows it. Out of scope for the first version.
- A failover must bring the tunnel up on the new owner without an operator, and the status must show which node holds the SAs.

## Staging

1. **1.21.0, site-to-site, no HA.** Route-based, PSK and certificates, model 1, status and an alert. Decision records and deviation rows first.
2. HA (active/passive, re-negotiate on failover).
3. Remote access (a CA story, a pool, EAP).
4. Model 2 (per-namespace daemons), if a tenant need appears.

## Decisions to raise

Each becomes a record in `docs/decision/` (next free `Q-VPN-n`, with a row in `docs/dev/OPEN-QUESTIONS.md`), commit on its own.

1. Scope of the first version: site-to-site only, or remote access too.
2. strongSwan only, or Libreswan as well.
3. Namespace model: shared charon (1) or one per namespace (2).
4. IPsec in HA for the first version: none (recommended), or active/passive.
5. Where certificates come from (the operator's, or a dmzd-managed CA) and how a PSK is stored and rotated (see [../KEY-ROTATION.md](../../admin/KEY-ROTATION.md)).
6. The proposal allow list and the policy for weak suites.

## Prospective testing plan

None of this exists yet. It follows the tiers of [../TESTING.md](../../ci/TESTING.md); rig runs always need the owner's go first (CLAUDE.md, RIG-ACCESS.md).

**Tier 1: unit and golden (no root, runs in `make check`)**
- Validator: table-driven cases per field (bad peer address, overlapping `local_networks` and `peer_networks`, an unknown proposal, a weak suite without an override, a PSK
  file with wrong mode, two tunnels with one name, namespace name rules). Test names cite the new `R-` ids.
- Render goldens: `swanctl.conf`, the interface units, the nft rules and the per-namespace JSON for each example (PSK, certificate, two tunnels in one namespace, two in
  separate namespaces). Bytes compared, first differing line reported.
- `vpn explain` for an IPsec tunnel agrees with the nft rules (the Q-FW-4 property), including the R-VPN-8 drop between tunnels in one namespace.
- The plan: ordering (namespace, then interface move, then daemon reload), idempotence (a second apply changes nothing), and secret handling (no secret in any rendered file
  other than the 0600 one).

**Tier 2: netns tests (root, local, no rig)**
- Two network namespaces on one host, a veth between them, strongSwan in each: the tunnel comes up, a ping crosses it, the XFRM interface exists only inside the target
  namespace, and the underlay namespace cannot see the decrypted traffic (tcpdump on the veth shows only ESP).
- Namespace isolation: two tunnels in different namespaces cannot reach each other; two in one namespace do not forward to each other (R-VPN-8).
- Lifecycle: `dmz-vpn up`, `reload` and `down` for IPsec; reload after a PSK change; a failed reload leaves the old tunnel up; teardown removes the interface and namespace.
- Interop matrix in containers or VMs with a second implementation: strongSwan to strongSwan, strongSwan to Libreswan, and, where available, one vendor image. IKEv2 only;
  PSK and certificate; NAT-T when one side is behind NAT.

**Tier 3: rig (the owner's go for each run)**
- Single: a site-to-site tunnel from the rig's firewall to a peer node; traffic from a LAN client to the far network; DPD (cut the path, the tunnel is detected down and the alert fires, the path returns and the tunnel recovers by itself).
- Reboot: the tunnel and its namespace come back after a reboot with no operator step.
- VIP-HA (once HA exists): kill the master; the standby re-negotiates; a continuous ping shows a bounded gap (state the target in the decision record); the status shows the new
  holder; the failed node rejoining does not break the tunnel.
- Rekey under load: a long transfer across a child-SA rekey and an IKE-SA reauth loses nothing.
- Key and PSK rotation: [../KEY-ROTATION.md](../../admin/KEY-ROTATION.md) steps for IPsec; the old secret is deleted on success.
- Performance: throughput and CPU with AES-GCM and the kernel's crypto, compared with WireGuard on the same rig (the perf phases of [../PERFORMANCE_TEST.md](../../ci/PERFORMANCE_TEST.md)), as a
  baseline and not a gate at first.

**Security checks**
- No secret on a command line or in `journalctl`; the swanctl socket is root-only; the allow list refuses weak suites; a certificate that is expired or has the wrong
  identity is refused and logged.

## Not decided

Everything above is a proposal. In particular: the field names, the version number, whether the XFRM interface is created by networkd or by the runtime, and whether remote
access is ever built.
