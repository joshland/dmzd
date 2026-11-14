// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-SW-43, Q-HA-28 (Z), report-13: once the pair is paired, Kea's HA listener and conntrackd bind the inner address of wgha0. Neither may start before the
// device and that address exist, and a bind failure must heal itself, so both units get these drop-in lines.

const keaOverlayDropin = "/etc/systemd/system/kea-dhcp4.service.d/dmz-overlay.conf"

// overlayAddrWait is an ExecStartPre command line that waits (60 s at most, then fails the start) for the inner address on wgha0.
func overlayAddrWait(o *model.LinkOverlay) string {
	return "ExecStartPre=/bin/sh -c 'for i in $(seq 120); do ip -6 -o addr show dev " + unitEsc(o.Iface) + " to " + unitEsc(o.Self.String()) +
		"/128 2>/dev/null | grep -q . && exit 0; sleep 0.5; done; exit 1'"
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
	exec := "ExecStart=\nExecStart=/usr/bin/conntrackd -C " + ctConf + "\n"
	if o := m.Ha.Overlay; o.Active() {
		u, s := overlayBoundUnitLines(o)
		return "# dmzd: conntrackd binds the inner address of " + o.Iface + " (R-SW-43).\n[Unit]\n" + strings.Join(u, "\n") + "\n\n[Service]\n" + exec + strings.Join(s, "\n") + "\n"
	}
	return "[Service]\n" + exec
}

// keaOverlayDropinFile adds the drop-in when the overlay is active. It is owned only then: an owned glob is part of plan.json, which the goldens (never
// paired) must not gain. A pair does not unpair, and a leftover drop-in only waits for an address that wgha0 no longer has on a removed overlay.
func keaOverlayDropinFile(m *model.Model, p *plan.Plan) {
	if m.Ha != nil && m.Ha.Overlay.Active() {
		p.Own(keaOverlayDropin)
		p.AddFile(keaOverlayDropin, keaOverlayDropinText(m.Ha.Overlay), plan.Component("dhcp"), plan.Notify("daemon-reload"))
	}
}
