# report-82: on a shared-WAN standby the doctor probes the internet with a negative packet size and reports "no answer"

- **Status:** fixed on branch (field proof pending: `dmzctl doctor` on the standby and on both nodes for the overlay)
- **Found:** 2026-11-30, the field pair, reading the dmzd command journal of both nodes
- **Area:** doctor (`internal/ctl/doctor/mtu.go` `checkInternet`)
- **Requirements:** R-DOC-4 (the internet probe), R-DOC-2 (the sweeps), R-OVL-8 (new: the peer's echo on the overlay)
- **Severity:** low. Four permanent warnings on every standby that are not true, which teach the admin to ignore `mtu.internet`.

## What happens

On a shared-WAN standby `wan0` does not exist, so its MTU reads as 0, and the IPv4 sweep runs `ping ... -M do -s -28 8.8.8.8`, which ping
rejects (`invalid argument: '-28'`); the IPv6 sweep fails with `connect: Network is unreachable` (the standby has no route out). Both are
reported as `warn mtu.internet <target> no answer from the target (not an MTU fault: it may be down or drop ICMP)`. 72 such pings in one day's
journal on the two nodes. The same doctor run on the standby says correctly `ok wan.lease the WAN wan0 is held by the peer (this node stands
by)` and `ok mtu.link wan0 WAN wan0 is not present`.

A related, smaller noise: `mtu.path admin overlay peer <overlay address> over wgadm-lan` gets no answer in either direction on the field pair,
while the API over the same overlay works (sync and key pulls succeed). Probably ICMPv6 echo is not accepted on the overlay interface (R-OVL-4 and
R-OVL-6 accept the overlay's UDP port and tcp 8443); to confirm.

## Expected

On a node where the WAN link is absent (a standby of a shared WAN) `mtu.internet` is one OK line, "this node stands by: the WAN is held by the
peer; the internet path is checked on the active node", and no ping is sent. A sweep never runs with a size below 0. A local error of ping
(`invalid argument`, `Network is unreachable`) is reported as what it is, not as "no answer". The admin overlay probe either gets an answer
(echo accepted on the overlay) or uses the API's TCP port.

## Reproduction

`dmzctl doctor` on the standby of a shared-WAN pair.

## Where in the code

`checkInternet` takes `host[m.Wan.Name].MTU` without checking that the link exists; `sweep` builds `-s hi-28` from it.

## Fix and test

Fixed on the branch:

- **The standby** (R-DOC-4): `checkInternet` first looks whether the WAN link exists. On a shared-WAN node without it (`ha.shared`), `mtu.internet` is
  one OK line, "this node stands by: the WAN wan0 is held by the peer; the internet path is checked on the active node", and no ping is sent; on any
  other node an absent WAN link is one warning (`the WAN link wan0 is not present: the internet path is not probed (see mtu.link)`), also without a
  ping. Test: TestInternet_RDOC4_StandbyOfASharedWAN (fails on the old code: it swept with `-s -28` and printed "no answer" per target).
- **The size floor and local errors** (R-DOC-2): `sweep` never probes below the smallest packet (28 bytes IPv4, 48 IPv6); it says `not probed: the
  egress MTU is 0, below the smallest ping packet of 28 bytes (is the link present?)`. A ping that exits 2 (iputils: an error other than no reply,
  e.g. `connect: Network is unreachable`, `invalid argument`) is reported as "ping failed on this node, nothing was sent: <ping's line> (not silence
  from the target, not an MTU fault)" and the size is not retried. Test: TestSweep_RDOC2_LocalErrorsAndTheSizeFloor.
- **The overlay echo** (new R-OVL-8): confirmed. The main ruleset accepted only udp to the overlay port and tcp 8443 on `wgadm-*` (R-OVL-4, R-OVL-7);
  ICMPv6 echo-request is accepted only per zone service, so the doctor's `mtu.path admin overlay peer` was dropped in both directions (the hold
  ruleset accepts echo everywhere, so it was only the main ruleset). The spec already asks the doctor to sweep each admin overlay peer (R-DOC-2), so
  the ruleset changes rather than the probe: each `wgadm-<path>` now accepts `ip6 saddr <the peer's overlay address of that path> icmpv6 type
  echo-request`, in both rulesets, from no other source (the overlay is a point-to-point tunnel between the pair's own nodes; the per-source ICMP
  limit still applies). Test: TestAdminOverlay_ROVL8_PeerEchoAccepted. **No golden change**: no example has an `admin` section, so no rendered golden
  file carries the rule (the golden tests pass unchanged). The rendered main and hold rulesets of a pair with
  `paths: [lan, ha]` pass `nft -c` (in an unprivileged user and network namespace).

## Related decisions

None.
