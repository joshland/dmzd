# report-83: on a shared-WAN standby `dmzctl apply --check` always reports a change the apply never makes

- **Status:** fixed on branch (field proof pending: `dmzctl apply --check` on the standby says changed=0)
- **Found:** 2026-11-30, the secondary of the field pair, 2.0.37
- **Area:** apply, the per-interface sysctl keys of new links
- **Requirements:** R-APPLY-62 (new), Q-CFG-4 (the per-interface keys of new links)
- **Severity:** low. A check that never comes back clean teaches the admin to ignore it.

## What happens

On the standby, every `dmzctl apply --check` prints `would write the per-interface keys of the new links: net.ipv4.conf.wan0.arp_announce=2
net.ipv4.conf.wan0.arp_filter=1 net.ipv4.conf.wan0.arp_ignore=1 net.ipv6.conf.wan0.disable_ipv6=1` and `changed=1`; the apply right after
reports `changed=0`, and the next check says the same again. `wan0` exists only on the node that holds the shared WAN.

## Expected

The check and the apply agree: on a node where `wan0` is absent by design (a shared-WAN standby), its per-interface keys are neither predicted
nor written; they are set when the guard creates `wan0` at a pivot (or the check says so in one OK line).

## Reproduction

`dmzctl apply --check` twice on a shared-WAN standby, with an apply between.

## Where in the code

The per-interface sysctl step of the apply (look for "per-interface keys of the new links"): the check lists links of the model that are absent
on the host; the apply skips them.

## Fix and test

Fixed on the branch (R-APPLY-62). `sysctlPrepare` looks at every link that has per-interface keys; a missing link went into the "later" list, which
the later step writes after the links are up. In check mode that step cannot look (nothing is created), so it predicted every missing link; the apply
looked again and skipped wan0. Now the shared WAN link (`Extras.SharedWan`), when it is absent, never enters the list: neither the check nor the
apply predicts or writes its keys, and the sysctl notes say once "the per-interface keys of wan0 (4) are not written: the link is absent on this
node, the peer holds the shared WAN; they are set when the guard creates wan0 at a pivot". A missing link that the apply itself creates (a VLAN,
say) is still predicted and written as before.

How wan0's keys are set at a pivot (checked, not a gap for these four): the guard's `wan.sh` `up()` creates the macvlan and writes
`net.ipv6.conf.wan0.disable_ipv6=1` and, in `quiet_arp`, `arp_ignore=1 arp_announce=2 arp_filter=1` before the link is up; and udev's
`99-systemd.rules` runs `systemd-sysctl --prefix=/net/ipv4/conf/wan0 ...` on every new network device, which applies the rest of
`/etc/sysctl.d/90-dmz.conf`. Remaining gap (in R-APPLY-62): that udev run is asynchronous, so a `sysctl:` key for the WAN beyond those four can land
a moment after wan0 is up; no test or rig block checks it.

Test: TestSysctlLater_RAPPLY62_SharedWanStandbyCheckAgreesWithApply (check and apply on a standby: no wan0 key predicted or written, a new VLAN's
key still is, the note is there; the check case fails on the old code with exactly the field's line).

## Related decisions

None.
