# report-44: a rolled-back takeover leaves a static IPv4 WAN without its address and default gateway when the NIC also has a SLAAC address

- **Status:** fixed in 1.40.80 (local KVM proof: tests/vm/flow.py V6; rig proof pending)
- **Found:** 2026-11-22. Rig 1b: after the takeover runs 744 (hosta-2) and 752 (hostb-2) neither node had a default gateway (owner, at the consoles:
  "neither had a default gateway that was the problem"). Reproduced on the local KVM bed.
- **Area:** cli (takeover rollback)
- **Requirements:** R-CLI-64, R-CLI-52 F2
- **Severity:** critical: the node answers on its own subnet only; everything routed (the CI server, the log shipper, the internet) is gone until
  someone is at the console, and the rollback reports success

## What happens

The takeover saves the addresses and routes of every physical NIC for the rollback's live restore and for its verification. A NIC with any dynamic
address was skipped as a whole ("left to its DHCP client"). A static IPv4 address next to a SLAAC IPv6 address (dynamic, finite lifetime) therefore
counted as dynamic: neither the IPv4 address nor the static default route was saved, the rollback put nothing back, and its verification checked
"the default route and 0 static address(es)" and passed. Whether the address and route came back was left to the node's own network configuration;
on rig 1b they did not.

## Expected

Each address family is judged apart: a dynamic IPv6 address leaves only IPv6 to its client; the static IPv4 address and the static routes are restored
and verified.

## Reproduction

`python3 tests/vm/flow.py V6` with 1.40.79: a static 10.0.2.15/24 and default route set by hand on eth0, a SLAAC address, sshd masked: V6.gateway and
V6.verified fail (eth0 has no address, no default route; state rolled-back).

## Where in the code

internal/ctl/host/live.go (liveRestore), internal/ctl/host/restore.go (takeSnapshot).

## Fix and test

`familyAddrs` splits a NIC's addresses by family with a dynamic flag per family; the live restore flushes and re-adds per family (`ip -4` / `ip -6`),
restores a family's static routes only when that family was restored, and the snapshot verifies the static IPv4 addresses and default route.
TestLiveRestore_RCLI64_StaticIPv4NextToSLAACIsRestored (fails on 1.40.79); V6 passes on 1.40.80 and fails on 1.40.79.

## Related decisions

Q-CLI-18; report-42 (the same runs, first read as a DNS loss), report-43 item 5.
