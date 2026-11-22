# report-42: rig-1b-takeover run 744 left hosta-2 without DNS: its runner and log shipper never came back

- **Status:** open (harness; hosta-2 needs the console)
- **Found:** 2026-11-22, while dispatching rig-1b-provision: run 747 (rig-1b-takeover) has waited for the rig1b-hosta runner since 06:50 UTC; hosta-2
  answers ping at 10.77.5.180 but sends nothing to Loki after 06:49:47 UTC (run 744, scenario T2 starting its takeover).
- **Area:** rig harness (tests/rig/takeover_flow.py restore_commands, node_ok); product behaviour as designed (R-CLI-68 confirm masks)
- **Requirements:** R-CLI-68, R-CLI-52
- **Severity:** high for the rig (a node lost until someone reaches its console); none for the product as far as known

## What happens

T1.take2 confirms a takeover; `host confirm` masks the suppressed units **persistently** (log: "Masked the suppressed services ...:
systemd-resolved-varlink.socket, systemd-resolved-monitor.socket, s..."). The harness restore (`restore_commands`) unmasks the resolved sockets with
`--runtime` only, so the persistent masks stay. `T1.end.reachable` still passed because `reach()` pins the CI server's address with `curl --resolve`: DNS
itself was never checked. T2 then started on a node whose resolver could not come back; the job died with the node, the 35 min safety net ran the same
restore lines, and the runner (which resolves git.ashbyte.com) and Alloy have stayed silent since.

## Expected

The restore undoes what a confirm did (persistent masks of the manifest's units), and the end check resolves the CI host through the node's own resolver.

## Recovery (console of hosta-2)

    systemctl unmask systemd-resolved.service systemd-resolved-varlink.socket systemd-resolved-monitor.socket
    systemctl restart systemd-resolved forgejo-runner alloy

or a reboot. Then cancel or let run 747 start.

## Fix and test

rig-1b-provision (tests/rig/provision_flow.py, 947587c) does both in its own cleanup (`suppressed_units()` unmasks persistently; `P*.end.dns` checks
`getent hosts` of the CI host). takeover_flow.py should take the same two changes (its owner session; not changed here to avoid a conflict), including its
safety script.
