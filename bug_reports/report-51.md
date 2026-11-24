# report-51: bootstrap skips the takeover on a fresh systemd-networkd install, then linkpair blames DAD for a missing ha0

- **Status:** fixed in 1.40.86 (field proof pending: dmzd-0)
- **Found:** 2026-11-23, owner, first `dmzctl bootstrap` of an HA primary on a fresh Arch install (1.40.84)
- **Area:** cli (bootstrap, host)
- **Requirements:** R-CLI-54
- **Severity:** high: the documented bring-up of a pair cannot work on a box installed with systemd-networkd, and the message points at the wrong cause

## What happens

The box was installed with systemd-networkd and without NetworkManager (a common Arch base install). `sudo dmzctl bootstrap` on the primary:

    ok            takeover   dmzd already manages the interfaces
    changed       pairing    issued a pairing token, ...
    dmzctl: cannot open the link-local socket on ha0: ll: ha0: no link-local address after 10s (DAD)
    refused       linkpair   dmzctl ha pair did not pin the peer (see above); ...

`ip -6 a` shows only `ens18`, `ens19`, `ens20`: no takeover ever ran, nothing was applied, no NIC was renamed and there is no `ha0`.

## Cause

`host.Managed` (internal/ctl/host/host.go) took "NetworkManager neither active nor enabled, systemd-networkd active" as proof that dmzd manages the
interfaces. A fresh networkd install has exactly that state, so the bootstrap takeover step said `ok` and skipped the takeover. `host check --tf-ready`
and the join's verdict used the same test. The linkpair step then ran `dmzctl ha pair` on an interface that does not exist, which waited 10 s for a
link-local address and reported DAD.

## Expected

The box counts as taken over only after a takeover was confirmed on it. A missing HA interface is named as such.

## Fix and test

`Managed` also requires the takeover status file (R-CLI-54, `/var/lib/dmz/takeover-status.json`) to say `confirmed`; a missing, failed, rolled-back
or corrupt file is not managed. The linkpair step checks `ip link show dev <ha link>` first and refuses with the interface name and `--rename-links`.
Tests: `TestManaged_RCLI54_NeedsAConfirmedTakeover` (the fresh-install case fails on the old code), `TestBootstrap_RCLI54_LinkpairNamesAMissingHALink`,
a new case of `TestTFReady_RCLI62_EachRowFailsAlone`. The bootstrap tests that simulate a confirm now also write the status file, as `host confirm` does.
docs/install/INSTALL.md section 3 now leads with bootstrap and lists these stops.

On a box set up by an older dmzctl, before the status file existed, a confirmed takeover is no longer recognised: bootstrap would take over again.
No field unit exists (owner, 2026-11-23), and the rig nodes never run bootstrap.

## Related decisions

Q-CLI-12, Q-CLI-13 (bootstrap), Q-HA-10 (the pairing of the link-local link).
