# report-125: the first apply with a VPN namespace through the daemon is refused: "Could not find the requested service dmz-vpn@<ns>.service"

**Status:** fixed in 2.1.70; proven by rig-fed pair run 1564 (the first IPsec apply through the daemon on both nodes)
**Found:** 2026-12-10, rig-fed pair run 1561 (feature ipsec, Fedora 45, both nodes)
**Area:** internal/apply (check mode, convergeOne)
**Requirements:** R-APPLY-45, R-APPLY-49, R-VPN-5
**Severity:** high: no node that has never had `dmz-vpn@.service` can apply its first VPN or IPsec tunnel through the daemon

## What happens

`dmzctl apply` goes through the daemon, whose apply starts with a check run. A VPN namespace (WireGuard or IPsec) brings the template
`/etc/systemd/system/dmz-vpn@.service` and starts the instance `dmz-vpn@<ns>.service`. On a node without the template `systemctl is-enabled`
says the instance does not exist; check mode forgives a missing unit only when the plan writes that unit's own file, or when the apply installs
packages. It looked for `/etc/systemd/system/dmz-vpn@ipsec.service`, which no plan writes, and the packages had already been installed by
`dmzctl` before the daemon's check (R-APPLY-64), so the apply was refused:
`dmzctl: a service did not start: dmz-vpn@ipsec.service: Could not find the requested service dmz-vpn@ipsec.service`.

The Arch rigs never met it: their nodes keep the template from earlier runs (the dead-man does not remove it).

## Expected

An instance of a template the plan installs is a change in check mode ("would start dmz-vpn@ipsec.service"), as any unit the plan installs.

## Fix and test

Check mode also looks for the template of an instance unit in the plan (`planInstallsUnit`). Test:
TestCheck_RAPPLY45_Report125_AnInstanceOfATemplateThePlanInstalls (fails on the old code with the rig's message); an instance of a template nothing
installs is still missing.

## Related decisions

R-APPLY-64 (packages are dmzctl's): why the packages no longer excuse the missing unit in the daemon's check.
