# IPsec site-to-site with dmzd

For joining your network to another site, or to a vendor's or cloud gateway, over IPsec when the other end does not speak WireGuard. dmzd offers **IKEv2, route-based** IPsec with strongSwan, one tunnel per peer, each in a network namespace of its own that the decrypted traffic never leaves except through your firewall policy. There is no remote-access (road-warrior) IPsec, no IKEv1 and no policy-based IPsec (R-IPSEC-1). The requirements are R-IPSEC-1 to R-IPSEC-24 in [spec/ipsec.md](../spec/ipsec.md); the decisions are Q-VPN-2, Q-VPN-3 and Q-VPN-4 (the last one is open and its choices are marked provisional).

## A first tunnel

```yaml
schema_version: 2
ipsec:
  tunnels:
    - name: hq
      peer: 198.51.100.7                  # the other gateway's address
      auth: {psk_file: /etc/dmz/ipsec/hq.psk}
      local_networks: [10.10.0.0/24]      # what this site offers
      peer_networks: [10.20.0.0/24]       # what the other site offers
      outbound:                           # what the site may reach on your LAN (default: nothing)
        default: deny
        rules:
          - {action: permit, to: lan, proto: tcp, ports: [443]}
      inbound: {default: allow}           # what your LAN may reach at the site
```

Put the key in place first, on the box, as root:

```
sudo dmzctl secret set /etc/dmz/ipsec/hq.psk       # paste the key; the file is mode 0600, owner root
sudo dmzctl apply
```

The secret is a file, never part of `dmzd.yml`. It must be under `/etc/dmz/ipsec/`. The key may not contain `{`, `}`, `#`, `"` or control characters; dmzd writes it to strongSwan encoded (`0s` and base64), and a key you give already as `0x…` (hex) or `0s…` (base64) is passed on as strongSwan reads it. Since 2.5.8 a key that holds `#`, or a tab or several spaces in a row, means the whole key as written: if the apply warns about it, set the same key on both ends. If the file is missing at apply you get a warning and the tunnel does not come up until you create it; a file readable by anyone but root is refused.

What dmzd does for you:

- installs strongSwan (only when the configuration uses IPsec);
- writes `swanctl.conf` (one connection per tunnel, started when strongSwan starts and restarted if the peer goes quiet), the secrets file (mode 0600) and the settings that keep strongSwan from touching your routing table;
- creates the XFRM interface named like the tunnel in a namespace (default `ipsec`; `namespace: <name>` puts a tunnel in its own), with its routes to the peer's networks;
- opens IKE (udp 500 and 4500) and ESP on the WAN **from the peer's address only**, to the tunnel's local address, and nothing else;
- applies your `outbound` and `inbound` policy with the same rules as a WireGuard site. `sudo dmzctl vpn explain hq --to 10.10.0.5 --port 443` says what the firewall does with a packet and why, from the same model that wrote the rules.

Tunnels in one namespace do not forward to each other. A tunnel you want isolated from the others gets its own `namespace:`.

## The keys of a tunnel

| Key | Meaning |
|---|---|
| `name` | unique; also the interface name and the name policy rules and `explain` use. It may not equal a WireGuard tunnel or namespace name |
| `peer` | the other gateway: an address (recommended) or a name |
| `local` | which of your addresses to use: `node` (this node's WAN address, the default), `vip` (the WAN VIP of an HA pair) or `wan` (the shared WAN address of a shared-WAN pair) |
| `local_id`, `remote_id` | IKE identities; default the two addresses. Set them when the other side expects a name |
| `auth` | `psk_file`, or `cert`, `key` and `ca` (files; the key under `/etc/dmz/ipsec/`, the certificate and CA where strongSwan reads them) |
| `ike`, `esp` | proposals, a string or a list. Default `aes256gcm16-prfsha384-ecp384` for IKE and `aes256gcm16` for ESP |
| `weak_override` | the one proposal string you accept although it is weak (below) |
| `unique` | what happens to a second IKE SA for the same peer: `no` (default: replaced only when the peer says it restarted), `never`, `keep` (refuse the new one), `replace` (delete the old one). Use `replace` on both ends of a dmzd pair |
| `initiate` | `true` (default): this end starts the tunnel and restarts it when it drops. `false`: it waits for the peer; traffic from this side still starts it. Set `false` on one end when both ends are dmzd, so the tunnel has one IKE SA (below) |
| `local_networks`, `peer_networks` | the traffic selectors. They must not overlap each other or another tunnel's `peer_networks` in the same namespace |
| `namespace` | the namespace the tunnel lives in; created if it does not exist |
| `inbound`, `outbound` | `default` and `rules`, as for a WireGuard site |

The `if_id` that ties the connection to its interface is a hash of the tunnel name: renaming a tunnel renumbers it, reordering the file does not.

### A peer that only speaks a weak suite

DES, 3DES, MD5, SHA-1 and MODP below 2048 are refused. If a vendor leaves you no choice, name the exact proposal string in `weak_override` on that tunnel, and use it in `ike` (or `esp`). The override is written into the rendered file, so whoever reads it sees what was accepted, and `dmzctl validate` prints a warning. Two weak suites in one tunnel need two tunnels. Give such a tunnel its own `namespace:`.

### Two dmzd sites

When both ends initiate, both start the tunnel at the same moment and strongSwan may keep two IKE SAs. Traffic works, but every rekey and liveness check happens twice and `swanctl --list-sas` shows the tunnel twice. Set `initiate: false` on one end. Choose the end that is less likely to change: on a VIP pair, let the pair initiate, because its new MASTER then starts the tunnel straight after a failover. A third-party peer needs no change; leave dmzd's side at the default. Set `unique: replace` on both dmzd ends as well, so that a duplicate left by a race (both ends restarted at once) is removed.

### When the peer is away

An initiating end never gives up. Each attempt retransmits with growing gaps (4, 7, 13, 23, 42 and 76 s, with some random jitter), and a new attempt follows when one ends, so the tunnel comes back on its own when the peer does, within about three minutes at worst. If the peer refuses outright (for a moment during its own apply it may not know the tunnel yet), the next packet for the tunnel starts it again. An answering end waits for the peer, or starts the tunnel when traffic for it arrives.

## Seeing and measuring

`dmzctl vpn status` shows each IPsec tunnel beside the WireGuard ones: state (up, connecting, down), the IKE and child SA age, the proposal, bytes in and out, the next rekey, and on an HA node whether this node holds the tunnel.

`GET /metrics` carries the same tunnel family for both kinds: `dmz_vpn_tunnel_up`, `dmz_vpn_tunnel_bytes_total`, `dmz_vpn_tunnel_packets_total`, `dmz_vpn_tunnel_sa_age_seconds`, `dmz_vpn_tunnel_rekeys_total`, with `kind="ipsec"` and `site="true"` for a site. There is no round-trip time for IPsec yet.

The alert **AL-VPN-1** (critical, after two minutes) fires for an IPsec tunnel or a WireGuard site that has no live session. See [ALERT-CATALOGUE.md](ALERT-CATALOGUE.md). When it fires:

1. `sudo dmzctl vpn status`: is it `connecting` (the peer does not answer or refuses) or `down` (charon does not run)?
2. `sudo journalctl -u strongswan` shows the negotiation. The usual causes are the peer's address or identity, a secret that differs, proposals that do not match, and a firewall in front of the peer that blocks udp 500 and 4500 or ESP.
3. `sudo swanctl --list-sas` and `sudo swanctl --list-conns` are the raw view.
4. Packets that arrive but are dropped inside: `dmzctl vpn explain`.

## Under high availability

- **VIP-HA pair** (`local: vip`): the VRRP master runs the tunnel; the standby keeps its interface and configuration but runs no charon and holds no SA. After a failover the new master negotiates. SAs are not synchronised between the nodes, so the gap is a fresh negotiation. Both nodes need the same secret files in `/etc/dmz/ipsec`; copy them yourself.
- **Shared-WAN pair** (`local: wan`): the node that holds the WAN runs the tunnel. Built to the render and the notify script; the guard's own pivot does not yet start and stop strongSwan, and no rig has measured the gap (R-IPSEC-14).

Active/active (both nodes hold a tunnel) is not built.

## What is not here

- IKEv1, policy-based selectors and remote access.
- A peer given as a **name**: charon resolves it, dmzd cannot, so the firewall accepts IKE and ESP on the local address from any source for that tunnel (R-IPSEC-24). Prefer an address.
- IPsec round-trip metrics, SA synchronisation, and the rig measurements (phase IP, [../ci/testing-phases.md](../ci/testing-phases.md)) are not done.

## For developers

The local bed `tests/ipsec/bed-dmzd.sh` (run by `tests/test_ipsec_bed.py`) renders two firewalls with `dmzd render`, lets `dmz-vpn` create the namespaces and the XFRM interfaces, runs charon in each and sends a ping through the tunnel, without root: `python3 -m pytest tests/test_ipsec_bed.py`.
