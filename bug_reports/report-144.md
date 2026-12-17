# report-144: the new hostname is set before the firewall is loaded, and multicast leaves on the shared WAN

**Status:** fixed in 2.5.1 (rig proof: run 1783, W.SW3.one-mac, nodes-silent and no-signalling)
**Found:** 2026-12-16, run 1770 (rig-sa, phase W, 2.5.0): W.SW3.one-mac, W.SW3.nodes-silent and W.SW3.no-signalling failed; each node's own NIC sent 3 IPv4 multicast frames to the ISP side
**Area:** apply (handler order), render (hostname)
**Requirements:** R-SW-17, R-CFG-64
**Severity:** medium: a few frames at the first apply or a rename, but an ISP that locks to one MAC sees a second one

## What happens

`/etc/hostname` was a file of component `network`, whose handlers run before the `firewall` component loads the main ruleset. On rig-sa-a the name was set at 19:46:19Z and the ruleset that drops
multicast on the WAN was loaded at 19:46:25Z. systemd-resolved logged the new name at once. That the frames are its LLMNR or mDNS announcements is inferred from the times; no capture shows their content.

## Expected

No multicast leaves on the shared WAN or its underlay (R-SW-17), also while a name changes.

## Reproduction

Phase W on rig-sa, block SW3. The order: TestHostname_RCFG64_HandlerSetsTheName.

## Where in the code

`internal/render/hostname.go` (the component of the two files). The place of `set hostname` in `handlerOrder` does not matter: each component runs its own handlers.

## Fix and test

`/etc/hostname` and `/etc/hosts` are component `other`, converged after `firewall`. Tests: TestHostname_RCFG64_HandlerSetsTheName (sysctl, then the ruleset, then the name), TestHostname_RCFG64_FilesAndHandler.

## Related decisions

Q-CFG-16.
