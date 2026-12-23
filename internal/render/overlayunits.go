// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-SW-43, Q-HA-28 (Z), report-13: once the pair is paired, Kea's HA listener and conntrackd bind the inner address of wgha0. Neither may start before the
// device and that address exist, and a bind failure must heal itself, so both units get these drop-in lines.

const keaOverlayDropin = paths.KeaOverlayDropin

// overlayAddrWait is an ExecStartPre command line that waits (60 s at most, then fails the start) for the inner address on wgha0. A failed wait says
// in the unit's journal what is missing and where to look (report-80: the loop restarted every 5 s and said nothing).
func overlayAddrWait(o *model.LinkOverlay) string {
	iface, self := unitEsc(o.Iface), unitEsc(o.Self.String())
	return "ExecStartPre=/bin/sh -c 'for i in $(seq 120); do ip -6 -o addr show dev " + iface + " to " + self +
		"/128 2>/dev/null | grep -q . && exit 0; sleep 0.5; done; echo \"dmz: the HA overlay " + iface + " has no address " + self +
		" after 60 s (interface missing or down: journalctl -b -u systemd-networkd, dmzctl doctor)\" >&2; exit 1'"
}

// overlayBoundUnitLines is the part of the drop-in both units share: order after the unit that sets the endpoint (networkd creates the device and the
// address), wait for the address, restart on failure without ever giving up.
func overlayBoundUnitLines(o *model.LinkOverlay) (unit, service []string) {
	unit = []string{"After=systemd-networkd.service dmz-ha-overlay-endpoint.service", "Wants=dmz-ha-overlay-endpoint.service", "StartLimitIntervalSec=0"}
	service = []string{overlayAddrWait(o), "Restart=on-failure", "RestartSec=5"}
	return unit, service
}

func keaOverlayDropinText(o *model.LinkOverlay) string {
	u, s := overlayBoundUnitLines(o)
	return "# dmzd: Kea's HA listener binds the inner address of " + o.Iface + " (R-SW-43).\n[Unit]\n" + strings.Join(u, "\n") + "\n\n[Service]\n" + strings.Join(s, "\n") + "\n"
}

func conntrackdDropinText(m *model.Model) string {
	// R-HA-35: the role step after every start; "-" so it never fails the start, "+" so it runs outside any sandbox the packaged unit may have (report-71)
	exec := "ExecStart=\nExecStart=" + sbin(m, "conntrackd") + " -C " + ctConf + "\nExecStartPost=-+" + ctRole + "\n"
	if o := m.Ha.Overlay; o.Active() {
		u, s := overlayBoundUnitLines(o)
		return "# dmzd: conntrackd binds the inner address of " + o.Iface + " (R-SW-43).\n[Unit]\n" + strings.Join(u, "\n") + "\n\n[Service]\n" + exec + strings.Join(s, "\n") + "\n"
	}
	// report-178: the HA link's address may not be set yet when the boot starts conntrackd, which then fails to bind its channel: retry
	return "# dmzd: conntrackd binds the HA link's address; it retries until networkd has set it (R-HA-35).\n[Unit]\nAfter=systemd-networkd.service\nStartLimitIntervalSec=0\n\n[Service]\n" +
		exec + "Restart=on-failure\nRestartSec=5\n"
}

// keaOverlayDropinFile adds the drop-in when the overlay is active. The path is owned quietly in every document (plan.OwnQuiet: plan.json, which the
// goldens carry, does not list it), so an apply that no longer renders it removes a leftover: a leftover drop-in waits 60 s for an address that wgha0 no
// longer has and fails Kea's start (report-14, rig run 325).
func keaOverlayDropinFile(m *model.Model, p *plan.Plan) {
	p.OwnQuiet(dropin(m, keaOverlayDropin))
	if m.Ha != nil && m.Ha.Overlay.Active() {
		p.AddFile(dropin(m, keaOverlayDropin), keaOverlayDropinText(m.Ha.Overlay), plan.Component("dhcp"), plan.Notify("daemon-reload"))
	}
}
