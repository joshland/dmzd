# HA over link-local: rootless netns spike (2026-11-03)

Setup: `unshare -rnm` (tmpfs on /var/run so `ip netns add` works), two netns p1/p2 joined by a veth, kernel 7.2.15, keepalived 2.4.3,
conntrack-tools 1.4.9 (both extracted from the pacman cache, no missing libs), system kea-dhcp4 with libdhcp_ha.so. Scripts and logs are in the
session scratchpad (t1.sh, t1b.sh, t2.sh, t4.sh, t6.sh). Everything ran rootless; no sudo, nothing committed.

## Results

| # | Question | Result | Evidence |
|---|---|---|---|
| 1a | keepalived, LL `unicast_src_ip`/`unicast_peer`, no zone | STARTS, but IPv4 VIP rejected | instance family follows the LL addresses: `(VI_1): address family must match VRRP instance [10.99.0.1/32] - ignoring`, then `(VI_1) No VIP specified; at least one is required` -> `exited with permanent error CONFIG` |
| 1b | same, IPv6 VIP (`fd00:99::1/128`) | PASS | `Entering BACKUP STATE`, then `Entering MASTER STATE` (prio 200); peer `master set to fe80::...`; kill master, standby sends NAs for the VIP (took over in ~4 s) |
| 1c | zone form `fe80::x%haa` (peer, and src) | FAIL | `malformed unicast peer address[fe80::...%haa]` and `malformed src address[...%haa]`; the zone form is not parsed at all. Zone is not needed: keepalived takes the instance `interface` |
| 1d | IPv4 transport 169.254.1.1/.2 on the link, IPv4 VIP | PASS | `Entering BACKUP STATE (init)`, `Entering MASTER STATE`, peer `master set to 169.254.1.1`; `10.99.0.1/32` on master only |
| 2a | conntrackd UDP with LL `IPv6_address`/`IPv6_Destination_Address`, `Interface ha*`, Mode FTFW and NOTRACK | PASS (starts, channel open) | `[notice] initialization completed` on both nodes in both modes; `conntrackd -s network` answers. Packet exchange not verified (no flows, no counters read) |
| 2b | scope as `fe80::x%haa` in the address | FAIL | `parsing config file in line (16), symbol '%': syntax error`. Zone comes from `Interface` |
| 2c | `SndSocketBuffer`/`RcvSocketBuffer` set | FAIL only in this rootless setup | `can't open channel socket: Operation not permitted` (SO_*BUFFORCE needs real CAP_NET_ADMIN); not an address problem. Same config without those two lines starts. Conntrack kernel side (netlink event socket) worked in the userns |
| 2d | controls: ULA and 169.254 UDP addresses | PASS | same `initialization completed` |
| 3a | Kea HA peer URL `http://[fe80::x%25haa]:8000/` (RFC 6874 encoded) | FAIL | `kea-dhcp4 -t` passes (URL not checked); live start: `CmdHttpListener::run failed: unable to setup TCP acceptor ...: bind: No such device` (the `25haa` is taken as the zone) |
| 3b | URL `http://[fe80::x]:8000/` no zone | FAIL (live) | listener cannot bind (the LL needs a scope); `-t` passes |
| 3c | URL `http://[fe80::x%ha0]:8000/` raw zone, SAME interface name on both nodes | PASS | `HA_SYNC_SUCCESSFUL ... (http://[fe80::...%ha0]:8000/)`, both reach `HOT-STANDBY`, `partner state is HOT-STANDBY` |
| 3d | same raw zone, different iface names (haa vs hab) | FAIL | `HA_HEARTBEAT_COMMUNICATIONS_FAILED ... (http://[fe80::...%hab]:8000/): Invalid argument`: both nodes read one shared config, and the peer's zone name must exist locally, so the HA interface needs the same name on both nodes |
| 3e | URL with ULA `http://[fd00:ba::1]:8000/` on the link (and on same-link inner iface) | PASS | `HA_SYNC_SUCCESSFUL ... (http://[fd00:ba::1]:8000/)`, `HOT-STANDBY` on both. Also PASS with IPv4 URLs. Not run over the WireGuard tunnel itself, but a ULA /126 carries traffic there (earlier spike) and Kea cares only about the address |
| 4 | DAD timing | measured | LL appears 0.012 s after `ip link set up`, `tentative`; bind() of a UDP socket to it while tentative: `OSError: [Errno 99] Cannot assign requested address`; not tentative at 1.632 s (this kernel, `dad_transmits`=1 default) |
| 5 | `addr_gen_mode` | PASS | `sysctl -w net.ipv6.conf.haa.addr_gen_mode=1` accepted in the userns. Mode 1 (stable-privacy) derives the LL from the machine-id, so the LL changes if the machine-id does; mode 0 (EUI-64) derives from the MAC. Not tested further |

## Configs used

keepalived, LL transport, IPv6 VIP (node 1; node 2 swaps addresses, priority 100):

```
vrrp_instance VI_1 {
  state BACKUP
  interface haa
  virtual_router_id 51
  priority 200
  advert_int 1
  unicast_src_ip fe80::a883:28ff:fed1:1798
  unicast_peer {
    fe80::3474:cdff:fe41:1cd8
  }
  virtual_ipaddress {
    fd00:99::1/128 dev haa
  }
}
```

keepalived, IPv4 fallback (node 1; `global_defs { router_id n1  vrrp_skip_check_adv_addr }` also set):

```
vrrp_instance VI_1 {
  state BACKUP
  interface haa
  virtual_router_id 51
  priority 200
  advert_int 1
  unicast_src_ip 169.254.1.1
  unicast_peer {
    169.254.1.2
  }
  virtual_ipaddress {
    10.99.0.1/32 dev haa
  }
}
```

Command: `keepalived -n -l -D -f CONF -p PID -r VPID -c CPID` (in each netns, under `timeout`). The failing forms used the same file with
`unicast_src_ip fe80::x%haa` / `unicast_peer { fe80::y%haa }`, or an IPv4 `virtual_ipaddress` with the LL addresses.

conntrackd (node 1; node 2 swaps; `Mode NOTRACK { }` also works):

```
General {
  HashSize 8192
  HashLimit 65535
  LogFile off
  Syslog off
  LockFile /path/c2-n1.lock
  UNIX { Path /path/c2-n1.sock }
  Filter From Userspace { Protocol Accept { TCP UDP } Address Ignore { IPv4_address 127.0.0.1 } }
}
Sync {
  Mode FTFW { }
  UDP {
    IPv6_address fe80::<local LL>
    IPv6_Destination_Address fe80::<peer LL>
    Port 3780
    Interface haa
  }
}
```

(Adding `SndSocketBuffer 1249280` / `RcvSocketBuffer 1249280` gives EPERM here only because of the rootless namespace. `Mode FTFW { }` needs the braces.)

Kea (kea-dhcp4 2.x, multi-threading default; the HA part, same file on both nodes except `this-server-name`; interface is named `ha0` on both nodes):

```json
"hooks-libraries": [
  {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
  {"library": "/usr/lib/kea/hooks/libdhcp_ha.so", "parameters": {"high-availability": [{
    "this-server-name": "s1", "mode": "hot-standby",
    "heartbeat-delay": 1000, "max-response-delay": 3000, "max-ack-delay": 1000, "max-unacked-clients": 0,
    "peers": [
      {"name": "s1", "url": "http://[fe80::AAAA%ha0]:8000/", "role": "primary", "auto-failover": true},
      {"name": "s2", "url": "http://[fe80::BBBB%ha0]:8000/", "role": "standby", "auto-failover": true}
    ]}]}}
]
```

Variants tried: `%25ha0` (FAIL, bind: No such device), no zone (FAIL), `fd00:ba::1` / `fd00:ba::2` (PASS), `10.0.0.1` / `10.0.0.2` (PASS).
Note: Kea needs `/run/kea` mode 750 for the control socket (unrelated to HA).

## Conclusion

1. Use LL directly: conntrackd (UDP `IPv6_address` = LL, zone via `Interface`, no `%` form) and Kea HA (raw `%ifname` zone in the peer URL, interface name identical on both nodes; `%25` does not work).
2. keepalived takes LL transport only with IPv6 VIPs: an IPv4 VIP with LL unicast_src_ip/peer is refused (address family must match). The `%zone` form is rejected everywhere.
3. A v4 transport (169.254.x.y/16 on the HA link, or any v4 on the link) is needed for keepalived while the VIP is IPv4; election works there. Running a second instance with an IPv6 VIP over LL is the alternative.
4. The inner ULA (WireGuard fd00:ba::/126) is the fallback for anything LL-hostile: Kea over ULA works, and a ULA/IPv4 address has no zone, no DAD-tentative window and no machine-id dependence.
5. Operationally: wait for the LL to leave `tentative` (about 1.6 s here) before starting the daemons, or set `nodad`/`dad_transmits 0`; give the HA interface the same name on both nodes; not tested: real packet exchange in conntrackd, the Kea run over the actual WireGuard tunnel, anything with real hardware.
