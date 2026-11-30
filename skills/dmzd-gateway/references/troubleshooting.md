# Diagnosing a running box

Field-proven patterns: a symptom, the read-only command that shows it, what it means, and what the user does. Every command here only
reads; anything that changes the box (an apply, a secret, a restart) is the user's to run. Never read a secret file to "check" it: `dmzctl
secret check` says whether it is in place.

Start broad: `dmz_test` (MCP) or `sudo dmzctl test` runs the self-test; the failing check ids point to the section below.

| Check id | Look at |
|---|---|
| `route.default`, `wan.gateway` | the WAN has no address or no default route: *The WAN lost its address* |
| `ha.state` | *HA pair* |
| `dhcp.kea`, `dhcp.socket` | Kea (`systemctl status kea-dhcp4`); on a pair also *HA pair* (Kea's peer is reached over the overlay) |
| `time.sync` | chrony has no reachable source: often the WAN or the overlay, not chrony |
| `api.lan` | nothing listens on the API port: from 1.40.102 the user sets `api: {listen: <LAN address>:8443}` in gateway.yml (schema 2) and applies; an older box needs `dmzd serve --listen` in a `systemctl edit dmzd` override |

## After a package upgrade

The package replaces the programs and restarts `dmzd`; it changes **no rendered file** (units, rules, network files). Those change only on
an apply. So after `pacman -Syu`:

    sudo dmzctl apply --check     # what the new version renders differently; changes nothing
    sudo dmzctl apply && sudo dmzctl confirm

An HA pair: each node, primary first. If `--check` shows more than the release notes explain, stop and ask.

## HE 6in4 tunnel (`sudo dmzctl ipv6 tunnel status`)

| What status shows | Meaning | What the user does |
|---|---|---|
| `update last never` while the box has run for a while | the 5-minute timer never got an update through. Before 1.40.100 the timer's unit had no `CAP_NET_ADMIN`; `journalctl -u dmz-he-update.service -n 5` shows `cannot re-point he-<wan> ... Operation not permitted` | upgrade to 1.40.100 or later, then apply (above) |
| `good 127.0.0.1`, or `NOT ACCEPTED` | the broker could not apply the update and kept the old endpoint. Most often tunnelbroker.net could not **ping the WAN address** (its checker is 66.220.2.74): `firewall.wan_to_local` without `icmp` drops it before 1.40.101 | 1.40.101 or later admits the checker by itself (then apply); before that, add `icmp` to `wan_to_local`. If pings get through, check the tunnel id, the account username and the tunnel's Update Key |
| `badauth` | the username or the update key is wrong | the user resets the key themselves: `! dmzctl secret set /etc/dmz/he/update.secret` (never paste it here) |
| `nohost` | `update.tunnel_id` is not this account's tunnel | fix `wan.ipv6.tunnel.update.tunnel_id` |
| `broker ... does not answer` with a good update | the tunnel endpoint is right but 6in4 does not pass | `firewall` must not block protocol 41 from `server_ipv4` (dmzd opens it); an upstream NAT or modem must pass protocol 41 |
| `device MISSING` | networkd did not create the tunnel | `networkctl status he-<wan>`; `wan.ipv6.tunnel.enabled: false` turns it off on purpose |

A routed /48 needs a route to every subnet behind the next router (`routes:` in the document, or BGP); a subnet the firewall has no route for sends its
return traffic out the tunnel.

## IPv6 to or through the LAN is dead for a minute or two after a reboot (a VM box)

The box itself reaches the IPv6 internet (`ping -6 -I <lan v6 address> 2001:4860:4860::8888` works), but a LAN router or host
gets nothing through, and then it starts working by itself after 1 to 2 minutes. The box has no neighbour entry for the LAN router
(`ip -6 neigh show dev <lan>`), and the router's entry for the box is `STALE`.

One cause, outside dmzd: the hypervisor's Linux bridge snoops multicast with no querier. In the field case that found this, turning
snooping off did **not** end the stall, so check it, but do not stop there; the open plan is `docs/investigation/INV-3-ipv6-stall-after-reboot.md` in
the dmzd repository. Neighbour discovery asks over multicast; the box's
reboot gives it a new bridge port, its group joins at boot are lost, and the bridge forwards the neighbour solicitations only after the
next MLD query (about 125 s). On the Proxmox host (read-only):

    cat /sys/class/net/<bridge>/bridge/multicast_snooping    # 1
    cat /sys/class/net/<bridge>/bridge/multicast_querier     # 0: the cause

The user changes the host (their call): `bridge-mcsnoop 0` (snooping off) or `bridge-mcquerier 1` (a querier) on the bridge in
`/etc/network/interfaces`, then `ifreload -a`. To prove it on a reboot: `sudo tcpdump -ni <lan> 'icmp6 and (ip6[40]=135 or ip6[40]=136
or ip6[40]=130 or ip6[40]=143)'` shows the solicitations arriving only after a query.

## The WAN lost its address

`ip -4 addr` shows no address on the WAN device (for a shared-WAN pair the device is `wan0`, a macvlan on the underlay, and it simply has no
`inet` line); `dmzctl ha status` shows `lease ... (EXPIRED)`. The DHCP client (dhcpcd) keeps asking; the journal has `failed to renew DHCP,
rebinding` then `DHCP lease expired`:

    journalctl -b | grep -E 'wan0: (failed to renew|DHCP lease expired|leased|soliciting)'

The upstream DHCP server stopped answering (the ISP modem, or on a test rig the fake ISP). dmzd is doing the right thing; the fix is upstream.
Everything that leaves through the WAN fails with it, including the box's own management traffic when its default route was the WAN's.
Note: before a fix, `dmzctl ha status` can still say `failover ready` on a node with an expired lease; trust the lease line.

## HA pair (`sudo dmzctl ha status`, on **both** nodes)

- `peer ... reachable on <ha-if>`: the HA link answers. The `path` lines say which kinds of evidence of the peer are alive: `ha_link`,
  `ll:<if>` (the peer guard's signed link-local heartbeat), `overlay`, `peer_lan`. `raw DOWN` with `last heard N s ago` on the `ll` line means
  the peer's guard has sent nothing for that long: look at the peer, not here.
- On the quiet peer: `sudo dmzctl ha status`, `systemctl status dmz-ha-guard`, and `ip -6 addr show dev <ha-if>`. The `fd..` overlay address
  must be there; Kea's partner and conntrackd talk over it, so a missing overlay address shows on the other node as Kea's
  `HA_COMMUNICATION_INTERRUPTED` every few seconds. 1.40.99 and later restore a lost overlay address during an apply (report-59).
- `state FAULT` with `hold on`: the guard keeps this node out on purpose; its reason is in `journalctl -u dmz-ha-guard`.
- `multicast on the WAN N packets dropped` is the guard counting what it stopped, not a fault.

The two nodes' shared sections (firewall, vpn, dns) must stay equal; `dmzctl ha convert` and the pair's runbook say how.
