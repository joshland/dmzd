# Split-HA field round: a checklist

For the first field test of split-ha (round 1, [../dev/SPLIT-HA-ROUND1.md](../dev/SPLIT-HA-ROUND1.md) step 7). The requirements are
[../spec/split-ha.md](../spec/split-ha.md); the documents to start from are [../../examples/split-ha/](../../examples/split-ha/) and the
snippet [../snippets/node-ha-split.yml](../snippets/node-ha-split.yml). Everything here runs as root on the node named; addresses below are the
examples' (documentation ranges), not a field unit's. Also follow [FIELD-TEST.md](FIELD-TEST.md) section 1 (the operations journal on before
anything changes).

## 1. What round 1 is

Both nodes carry traffic. Each owns a **slice**: a VIP on every LAN zone, a WAN VIP and a part of each zone's DHCP range. Kea gives each client
its slice's VIP as router. `dmz-ha-guard` elects each slice with dmzd's own elector (keepalive-dmzd): signed frames on IPv6 link-local over the
HA link and every LAN zone, never on the WAN. **keepalived does not run** on a split node. A node has **no IPv4 address of its own** on the WAN
or a LAN: every IPv4 address there is a slice's VIP (Q-HA-49).

Not in round 1 (refused by the validator, or not built): BGP or BIRD, VPN site peers, IPv6 VIPs, WAN shaping, the lease witness,
`dmzctl ha failback <slice>`, three or more nodes.

## 2. Before you go

- dmzd **2.1.84 or later** on both nodes (`dmzctl --version`): 2.1.83 still elected with keepalived.
- Cabling, per node: the WAN port to the ISP's segment; each LAN zone's port to its switch; a **direct cable** between the two nodes for the HA
  link (it carries the elector, conntrackd's sync and the config sync).
- A **management path that is not the WAN or a LAN zone**, or console access: a split node with no slice has no IPv4 address on the WAN or
  the LANs. It is reached over IPv6 link-local on a LAN (`ssh root@fe80::1%<iface>` for the primary, `fe80::2` for the secondary) or over the
  HA link from its peer.
- From the ISP: a WAN subnet of **/29 or larger** (the gateway, one VIP per slice, nothing for the nodes). The ISP must accept a MAC change for
  an address by gratuitous ARP (the slice's WAN VIP moves from one node's NIC to the other's).
- Both node.yml files: the same networks, slices and `vrid`; `role` and the HA link addresses mirrored. dmzd.yml the same on both
  (`dmzctl ha sync push` keeps it so).
- The pair's keys in place on both: `ha.sync_key_file` (the elector signs every frame with it; the guard does not start without it) and
  `ha.auth_pass_file` (still required by the validator in round 1).

## 3. Check the documents on each node

```
dmzctl validate                     # no problem; read the warnings
dmzctl apply --check                # no keepalived.conf, keepalived disabled and stopped, dmz-ha-guard started, /etc/dmz/ha-guard.json
```

## 4. Bring the pair up

Take over both nodes as for any pair ([../install/HA-CONVERT.md](../install/HA-CONVERT.md)). Then start both guards **together**, so each
node wins its own slice by priority at once (one node that comes up alone carries every slice, and the peer coming up later takes its own
back only after the 300 s hold-down, R-SPLIT-5):

```
systemctl restart dmz-ha-guard      # on both nodes, at the same time
```

Wait about 15 s (the startup grace is three dead intervals).

## 5. What to expect

On each node:

```
ip -br addr show                    # the node's own slice's VIPs on the WAN and each LAN; fe80::1 (primary) or fe80::2 (secondary) on the LANs
dmzctl ha status                    # slices: its own "carried here", the peer's "carried by the peer"; "elector active"
systemctl is-active keepalived      # inactive
journalctl -u dmz-ha-guard -b       # "split-ha: elector running, 2 slice(s) over ha0, lan0", then MASTER for its own slice
```

On clients: a lease from its slice's range with its slice's LAN VIP as router; the ISP sees its traffic from its slice's WAN VIP.

## 6. The failover tests, in this order

1. **Clean stop**: `systemctl stop dmz-ha-guard` on one node. Its slice moves to the peer at once (a STOP frame); a TCP connection of one of its
   clients keeps running; `dmzctl ha status` on the peer says the peer's slice is carried here (the owner takes it back 300 s after it is
   ready).
2. **Return and hold-down**: `systemctl start dmz-ha-guard`. Nothing moves for 300 s; then the node takes its own slice back, and only its
   own. Check that a client of that slice keeps its TCP connection (the bed checks it on failover only). With `ha.preempt: false` nothing moves back; to give a slice
   back then, `dmzctl ha maintenance on` on the node holding both, wait until the other holds both, `dmzctl ha maintenance off`, and restart both
   guards together (section 4). (`dmzctl ha failback <slice>` is not built.)
3. **Update sequence**: reboot one node; when it is back and `dmzctl ha status` shows its peer heard, reboot the other inside the 300 s. No slice
   is left unheld at any moment (watch `ip -br addr` on both, or a client's ping to its gateway).
4. **Crash**: `systemctl kill -s KILL dmz-ha-guard` on one node. Its VIPs disappear within about 2 s by themselves (the address lifetime);
   systemd restarts the guard; within 30 s every VIP is on exactly one node.
5. **Cable**: pull a node's LAN cable. That node yields every slice (carrier); put it back and the slice returns after the hold-down.
6. **WAN**: pull a node's WAN cable. After three failed gateway checks (about 6 s) it yields every slice.
7. **HA link**: pull the HA cable alone. **Nothing moves** (the LAN path still carries the elector); conntrackd's sync stops until it is back.
8. **Wrong key**: on the secondary only, copy `ha.sync_key_file` aside, write another key into it and `systemctl restart dmz-ha-guard`. Within a
   second `dmzctl ha status` on both nodes says `KEY MISMATCH` and `dmzctl doctor` raises AL-HA-34; the secondary takes **no** slice while the
   primary carries them (Q-HA-54). Put the right key back and restart the guard; the slice returns after the hold-down.

## 7. What to save when something is wrong

On both nodes, right after the event:

```
dmzctl ha status > ha-status.txt
ip -br addr show > addr.txt; ip route > route.txt
journalctl -u dmz-ha-guard -u conntrackd -u kea-dhcp4 -b --no-pager > ha-journal.txt
cat /run/dmz/ha.slice.* /run/dmz/ha.state; tail -n 50 /run/dmz/keepalived.log
dmzctl journal show --since 2h > ops-journal.txt
```

Field details (addresses, names, configurations) stay out of the public repository: attach them to the bug report outside the repository, as
`bug_reports/README.md` says.

## 8. Undo

`dmzctl restore` to the restore point taken before the takeover, on each node, or set `ha.mode` back to active-standby with `address` keys and
apply. Change both nodes together.
