# report-80: a wrong mode on `/etc/dmz/ha` locks networkd out of the HA overlay key; nothing notices until the next boot

- **Status:** open
- **Found:** 2026-11-30, the secondary of the field pair (shared-WAN HA), the first reboot after `ha add` (a kernel update), on 2.0.37
- **Area:** apply (`internal/apply/component.go` `linkOverlayKey`), doctor, the link-local HA overlay `wgha0` (R-SW-43)
- **Requirements:** R-SW-43 (Kea and conntrackd bind the overlay's inner address), R-SEC-41 (secret directories); new ids for the fix
- **Severity:** high. After a reboot the node is not a standby: no `wgha0`, so Kea and conntrackd loop in their start step, the guard waits for
  Kea and keepalived never starts. A failover in that state loses DHCP and every flow. Before the reboot nothing shows it.

## What happens

systemd-networkd reads `/etc/dmz/ha/wgha0.key` (root:systemd-network 0640) as the user `systemd-network`, so it needs to traverse `/etc/dmz/ha`.
On the field node the directory had a mode or owner that did not let it (the key file itself was right). At boot:

    systemd-networkd: wgha0: Failed to read private key from '/etc/dmz/ha/wgha0.key', ignoring network device: Permission denied

then `dmz-ha-overlay-endpoint.service` fails (`Unable to modify interface: No such device`), `kea-dhcp4` and `conntrackd` stay `activating`
(their overlay drop-in waits 60 s for the inner address, fails, restarts every 5 s without limit), the guard reports "sync bound (60 s) reached,
still waiting for kea", keepalived stays inactive. `chown root:systemd-network /etc/dmz/ha; chmod 0750 /etc/dmz/ha; networkctl reload; systemctl
restart dmz-ha-overlay-endpoint` recovered the node in seconds.

Before the reboot the node looked healthy: the interface created at `ha add` time kept running, and the doctor, `ha status` and every apply
were silent.

What changed the directory is not known (a manual copy of the secrets to the secondary the day before is the candidate; `bootstrap --join`
also creates secret directories with 0700 when they are missing, `internal/ctl/bootstrap/join.go`).

## Expected

An apply on a node with the overlay leaves `/etc/dmz/ha` traversable by systemd-network every time, and the doctor reports, before any reboot,
a key that networkd cannot read.

## Reproduction

A paired node with the overlay: `chmod 0700 /etc/dmz/ha`; `dmzctl apply` (no change reported), `dmzctl doctor` (no finding); reboot.

## Where in the code

`internal/apply/component.go` `linkOverlayKey`: when the key file already has the pair key's bytes it returns before `MkdirMode("/etc/dmz/ha",
0o750)` and the chown, so the directory is fixed only when the key is (re)written. The doctor has no check of the key's readability.

## Fix and test

To build: (1) the apply always enforces `/etc/dmz/ha` 0750 root:systemd-network and the key 0640 root:systemd-network when the overlay is
active, and reports a change when it corrects one; (2) a doctor DEFECT when `wgha0`'s key (and the admin overlay keys) cannot be read by
systemd-network, or the overlay is configured but its interface is absent, naming the fix; (3) the stale guard hold reason in `ha status` when
the hold is off. Tests naming the new ids.

## Related decisions

None.
