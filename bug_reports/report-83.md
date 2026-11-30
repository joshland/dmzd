# report-83: on a shared-WAN standby `dmzctl apply --check` always reports a change the apply never makes

- **Status:** open
- **Found:** 2026-11-30, the secondary of the field pair, 2.0.37
- **Area:** apply, the per-interface sysctl keys of new links
- **Requirements:** R-APPLY (check mode must predict the apply)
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

To build, with a test naming the R-id.

## Related decisions

None.
