# IPsec site-to-site (R-IPSEC)

Status of this file: **planned**. Nothing here is built; every requirement is `planned` and production code may not cite one until it is `built` with a test (the spec gate). Decision: [Q-VPN-2](../decision/Q-VPN-2.md) (owner, 2026-12-03). Lives in NEXT ([../dev/NEXT-RELEASE.md](../dev/NEXT-RELEASE.md), section 2); active/active is in NEXT-NEXT. Review by the owner pending: the points that are choices rather than decisions are marked **(to confirm)**.

dmzd's VPN is WireGuard ([vpn.md](vpn.md)). IPsec exists because other people's gear (cloud gateways, vendor firewalls, partner sites) speaks nothing else. The aim is that an IPsec tunnel behaves, to the rest of dmzd, like a WireGuard tunnel: an interface in a namespace, the same peer policy, the same `vpn explain`, the same alerts and metrics. The earlier design discussion is archived history and is not a reference.

## 1. Scope and stack

**R-IPSEC-1** (planned; Q-VPN-2) dmzd shall offer IPsec **site-to-site**, IKEv2, **route-based only**, with **strongSwan** (`swanctl`, `charon`, VICI) as the one stack. Not offered: policy-based IPsec (Q-VPN-2: "I plan to resist policy routing unless I have an actual user who really wants it"), IKEv1, remote access (road-warrior IKEv2), Libreswan (revisited only when a RHEL-family platform is supported; owner, 2026-12-03). A peer that insists on policy selectors is served by a route-based tunnel with wide selectors where the peer allows it, and is otherwise out of scope.

**R-IPSEC-2** (planned; Q-VPN-2) strongSwan shall be installed only when a configuration uses IPsec (a feature package, as Kea is), and its absence with a configuration that uses IPsec shall be a validation error naming the package.

## 2. The configuration

**R-IPSEC-3** (built, gap; TestSchemaV2_RIPSEC3_Section, TestIPsec_RIPSEC4_Section; Q-VPN-2, Q-VPN-3; schema 2, `internal/config/schema_v2.json`, generated from `internal/sysctl`) `ipsec.tunnels` is a list in a top-level `ipsec:` object (Q-VPN-3 option A: not under `vpn`, whose keys are namespace names); each tunnel has a unique `name` (the same name rules as WireGuard tunnels), `peer` (address or name), `local` (`node`, `vip` or `wan`, R-IPSEC-8), `local_id` and `remote_id` (default: the local and peer addresses), `auth` (a PSK file path, or certificate, key and CA file paths; never inline secrets), `ike` and `esp` proposals (R-IPSEC-12), `local_networks`, `peer_networks`, `namespace` (optional: the `vpn` namespace the tunnel lives in, created when it does not exist) and the same inbound policy vocabulary as a WireGuard site (`inbound: {default, permit}`, R-VPN-*). Built: the schema fragment (`internal/sysctl/schema_ipsec.go`, generated into schema_v2.json) and the validator. Gap: nothing reads the section yet (no model, no renderer); the key names are the owner's to confirm (`weak_override` is added by R-IPSEC-12; `inbound` takes `default` and `rules` and its rules are not yet checked).

**R-IPSEC-4** (built, gap; TestIPsec_RIPSEC4_Section, TestIPsec_RIPSEC4_ReachesValidate; Q-VPN-2) Gap: the secret-file checks (existence and mode, R-IPSEC-11) are not made, and a tunnel name is not yet checked against the `vpn` tunnel names and the allocation of R-IPSEC-5. The validator shall refuse: an unknown or duplicate tunnel name; a `peer` that is not an address or a name; `local_networks` and `peer_networks` that overlap each other or any other tunnel's `peer_networks` in the same namespace; an empty `peer_networks`; an unknown or weak proposal without an override (R-IPSEC-12); a secret file that does not exist or is readable by anyone but root (R-IPSEC-11); `local: vip` without HA, and `local: wan` without a shared-WAN pair.

**R-IPSEC-5** (planned; Q-VPN-2) Each tunnel shall be rendered from the typed model into `swanctl.conf` (a connection per tunnel with `if_id_in` and `if_id_out` set to the tunnel's allocated `if_id`), one XFRM interface, the nft rules and the per-namespace state the WireGuard path already writes. Rendered output comes from typed models, never from patching text; allocation of `if_id`, interface names and namespaces follows the allocation rules of [vpn.md](vpn.md) (8.8).

## 3. The interface and the namespace

**R-IPSEC-6** (planned; Q-VPN-2: "I prefer to deliver IPsec to a network namespace which is isolated") A tunnel's XFRM interface, named `xfrm-<name>` (or the allocated short name), shall be created where charon runs, moved into the tunnel's namespace, and carry the tunnel's inner traffic only there. IKE and ESP stay on the underlay; the decrypted traffic appears only inside the namespace. Namespace creation, forwarding and teardown order are those of `dmz-vpn@<namespace>` (R-VPN-8): create the namespace, then the interface, then the daemon reload; the reverse on removal. Tunnels that share a namespace do not forward to each other (R-VPN-8).

**R-IPSEC-7** (planned; Q-VPN-2) One charon on the host terminates IKE for every tunnel (model 1). A charon per namespace (model 2) is not built; the schema is the same for both, so it can be added without a configuration change.

**R-IPSEC-8** (planned; Q-VPN-2: "IPsec to be delivered on VIPs or on the node's addresses") The tunnel's local address (`local`) shall be: `node`, the node's own address on the WAN (or, with several, the one the route to the peer uses); `vip`, the WAN VIP of a VIP-HA pair, held only by the VRRP MASTER; `wan`, the shared WAN address of a shared-WAN pair, held only by the node that holds the WAN. charon is told the local address explicitly; a tunnel whose local address is absent on this node is not started (R-IPSEC-15).

## 4. Policy, firewall, secrets

**R-IPSEC-9** (planned; Q-VPN-2) The peer policy of an IPsec tunnel shall be the WireGuard site policy (R-VPN-4, R-VPN-8, 8.6): the same `permit` vocabulary, the same default, the same nft sets, keyed on the XFRM interface; `dmzctl vpn explain` shall explain an IPsec tunnel from the same model as the rules (the Q-FW-4 property).

**R-IPSEC-10** (planned; Q-VPN-2) The main ruleset shall accept IKE (udp 500) and NAT-T (udp 4500) and ESP (protocol 50) from the configured peer address only, on the local address of the tunnel, and nothing else for IPsec.

**R-IPSEC-11** (planned; Q-VPN-2) Secrets (a PSK, a private key) shall be files of mode 0600, owner root, referenced by path, never in `gateway.yml`, in a rendered world-readable file, on a command line or in the journal. The swanctl socket shall be root-only. A secret is read at install and reload; rotation follows the key rotation procedure of [vpn.md](vpn.md) (8.11) once its IPsec steps are written, and the old secret is deleted on success.

**R-IPSEC-12** (planned; Q-VPN-2) Proposals shall be validated against an allow list. Default: IKE `aes256-sha384-ecp384` or `aes256gcm16-prfsha384-ecp384`, ESP `aes256gcm16`. Refused without an explicit per-tunnel override that raises a warning: DES, 3DES, MODP below 2048, SHA-1, MD5. The override names the weak suite so a reader of the file sees it. **(to confirm)** the exact default list.

## 5. High availability

**R-IPSEC-13** (planned; Q-VPN-2: "single-node and shared-ha support, then vip-ha") Staging: (1) single node and shared-WAN pair, (2) VIP-HA. Each stage is complete (spec, validation, render, rig phase IP, perf results) before the next starts.

**R-IPSEC-14** (planned; Q-VPN-2) On a **shared-WAN pair** the guard decides who holds the WAN and IKE follows it: the node that holds the WAN runs the tunnels; the other holds no SAs. After a failover the new holder negotiates; the gap is measured, not promised (R-IPSEC-20). Both nodes carry the same tunnel identity and secret (as WireGuard under HA, R-VPN-14).

**R-IPSEC-15** (planned; Q-VPN-2) On a **VIP-HA pair** each node has its own XFRM interface (a VTI endpoint on each firewall) and the same tunnel identity. The VRRP MASTER runs the tunnel (active/passive); the standby keeps its interface and configuration but holds no SAs and answers no IKE; a role change starts the tunnel on the new MASTER and stops it on the old one (notify hook, as the WireGuard peers of Q-HA-6). SA synchronisation between the nodes is not built. The standby's routes to the far networks are present but not preferred, so a role change needs no route change. Active/active (both nodes hold a tunnel, routing picks the path) is not built and is NEXT-NEXT: it needs routing over the tunnel and test endpoints that accept two tunnels.

## 6. Status, metrics, alerts

**R-IPSEC-16** (planned; Q-VPN-2) `dmzctl vpn status` shall show each IPsec tunnel beside the WireGuard ones: state (up, connecting, down), the IKE and child SA age and proposal, bytes and packets in and out, the last rekey, and on an HA node which node holds the SAs. SAs are read over VICI.

**R-IPSEC-17** (built, gap; TestCollect; Q-VPN-2: "performance metrics for both ... load, performance and latency") `GET /metrics` shall export, for every tunnel peer of either kind (labels `tunnel`, `kind`, `peer`, and `namespace` inside a VPN namespace; an IPsec peer label is the connection name), `dmz_vpn_tunnel_up{...}`, `dmz_vpn_tunnel_bytes_total{tunnel,kind,direction}`, `dmz_vpn_tunnel_packets_total{...}`, `dmz_vpn_tunnel_sa_age_seconds{tunnel,kind}` (the WireGuard handshake age; the IPsec child SA age), `dmz_vpn_tunnel_rekeys_total{tunnel,kind}` and `dmz_vpn_tunnel_rtt_seconds{tunnel,kind}` (an ICMP probe through the tunnel to the peer's tunnel address, when the tunnel names one). **Built (2.0.63, 2.0.64) for WireGuard**: `up` (a handshake within 180 s), `bytes_total{direction}`, `sa_age_seconds`, `rekeys_total` (the handshakes the exporter has seen change per peer since it started; the first sight counts none), `rtt_seconds` (an ICMP probe through the tunnel to the peer's single host address, `/32` or `/128`, run in the background every 15 s for at most 16 live peers; no sample for a peer behind a whole network or that does not answer) and, per interface and not per peer, `packets_total{direction}` (no `peer` label). They are read from `wg show all dump` and `ip -s link` in the main namespace and in every VPN namespace (`ip netns exec`); the legacy `dmz_wg_peer_*` series stay and gain a `namespace` label. Not built: everything for IPsec.

**R-IPSEC-18** (planned; Q-VPN-2) The engine shall raise an alert for a tunnel that stays down (a new id in the catalogue, problem, critical after a hold time), naming the tunnel and the peer, for IPsec and WireGuard alike.

## 7. Tests and measurements

**R-IPSEC-19** (planned; Q-VPN-2) Tier 1, in `make check`: validator cases per field (R-IPSEC-4), render goldens per example (PSK, certificate, two tunnels in one namespace, two in separate namespaces, `local: node|vip|wan`), `vpn explain` agrees with the rules, the plan's order and idempotence, and no secret in any rendered file other than the 0600 one. Golden examples are the owner's directory (`reference/`): new examples go to the owner as a patch.

**R-IPSEC-20** (planned; Q-VPN-2: "the multi-rig test apparatus over WireGuard and IPsec") **Rig phase IP**, the IPsec twin of phase X (`X.S2S`): one apparatus, two transports. It runs on the cross-rig profile (the shared-ha pair, hostc, cli2) and has these blocks, each repeated for WireGuard and for IPsec with the same checks and the same probes so results compare:
- `IP.S2S`: tunnel up; the LAN clients of both sites reach each other (http, banner, a 1300-byte packet with DF); the policy denies tcp/22; the XFRM interface exists only in the tunnel's namespace and the underlay shows only ESP.
- `IP.HA`: soft and hard failover of the shared-WAN pair under probes from both sites: the outage per transport against stated limits (to be set from the first results, not guessed), the new holder's SA or handshake fresh, the old holder takes the address back.
- `IP.REKEY`: a long transfer across a child-SA rekey and an IKE reauth loses nothing; for WireGuard across a handshake rekey.
- `IP.REBOOT`: the tunnel and its namespace return after a reboot with no operator step.
- `IP.PERF`: for each transport the same set: throughput (single stream and parallel), CPU of the firewall and the peer, latency (idle and under load), loss, and the rekey and failover gaps. Results are exported with R-IPSEC-17's metrics, scraped into the run's artifacts and added to the perf results ([../ci/PERFORMANCE_TEST.md](../ci/PERFORMANCE_TEST.md)) as a baseline, not a gate, at first.
Single-node (hostc) runs `IP.S2S`, `IP.REKEY` and `IP.PERF`; VIP-HA adds `IP.HA` on rig 1 when stage 2 is built. A local tier below the rigs (two network namespaces on one host with strongSwan in each, no root rig) proves the namespace isolation and the lifecycle before any rig run. **The bed exists (2026-12-03)**: `tests/ipsec/bed.sh`, run by `tests/test_ipsec_bed.py` (skips without strongSwan or the kernel modules), builds two site namespaces with a charon each and a route-based tunnel (`if_id`, XFRM interface) and checks the negotiation, a ping across, ESP bytes counted and the interface living only in the site namespaces. It uses hand-written `swanctl.conf`; dmzd renders nothing for IPsec yet, and the lifecycle (create, reload, remove, order of R-IPSEC-6) is not exercised.

## Not built

Everything above. In particular: the schema keys, the allow list's exact content, the metric names, the phase's limits, the alert id.
