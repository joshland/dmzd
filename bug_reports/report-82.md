# report-82: on a shared-WAN standby the doctor probes the internet with a negative packet size and reports "no answer"

- **Status:** open
- **Found:** 2026-11-30, the field pair, reading the dmzd command journal of both nodes
- **Area:** doctor (`internal/ctl/doctor/mtu.go` `checkInternet`)
- **Requirements:** R-DOC-4 (the path MTU checks)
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

To build, with a test naming the R-id: the absent-WAN case, the floor on the probe size, local ping errors told apart from silence; the overlay
echo (ruleset or probe).

## Related decisions

None.
