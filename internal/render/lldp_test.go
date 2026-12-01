// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestNetwork_RLINK14_Render: LLDP= and EmitLLDP= are written only where the config asks (R-LINK-14, Q-LINK-2): the per-link `lldp:` overrides the
// top-level default, the WAN never gets EmitLLDP, and a config without the key renders neither line anywhere.
func TestNetwork_RLINK14_Render(t *testing.T) {
	const ex = "gateway-ha-vpn"
	top := func(body string) func(string) string {
		return func(s string) string {
			return strings.Replace(s, "hostname: fw-a\n", "hostname: fw-a\nlldp: "+body+"\n", 1)
		}
	}
	link := func(old, body string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, old+"  lldp: "+body+"\n", 1) }
	}
	chain := func(fs ...func(string) string) func(string) string {
		return func(s string) string {
			for _, f := range fs {
				s = f(s)
			}
			return s
		}
	}
	type want struct{ wanRecv, wanSend, lanRecv, lanSend, haRecv, haSend bool }
	for _, tc := range []struct {
		name string
		edit func(string) string
		want want
	}{
		{"default off", func(s string) string { return s }, want{}},
		{"top enabled", top("{enabled: true}"), want{true, false, true, false, true, false}},
		{"top enabled and advertise: the default never reaches the WAN", top("{enabled: true, advertise: true}"), want{true, false, true, true, true, true}},
		{"top disabled", top("{enabled: false, advertise: false}"), want{}},
		{"wan advertises on its own key", link("wan:\n", "{advertise: true}"), want{wanSend: true}},
		{"wan advertise false beats nothing", link("wan:\n", "{enabled: true, advertise: false}"), want{wanRecv: true}},
		{"per link only", chain(link("wan:\n", "{enabled: true}"), link("lan:\n", "{enabled: true, advertise: true}")), want{wanRecv: true, lanRecv: true, lanSend: true}},
		{"link overrides top", chain(top("{enabled: true, advertise: true}"), link("lan:\n", "{enabled: false, advertise: false}")),
			want{true, false, false, false, true, true}},
		{"link advertise only", func(s string) string {
			return strings.Replace(s, "    name: ha0\n", "    name: ha0\n    lldp: {advertise: true}\n", 1)
		}, want{haSend: true}},
		{"link inherits the unset key", chain(top("{enabled: true}"), link("lan:\n", "{advertise: true}")), want{true, false, true, true, true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := rqPlanEdit(t, ex, tc.edit)
			for _, f := range []struct {
				file       string
				recv, send bool
			}{
				{"10-dmz-wan.network", tc.want.wanRecv, tc.want.wanSend},
				{"10-dmz-lan.network", tc.want.lanRecv, tc.want.lanSend},
				{"10-dmz-ha.network", tc.want.haRecv, tc.want.haSend},
			} {
				txt := rqFile(t, p, "/etc/systemd/network/"+f.file)
				if got := strings.Contains(txt, "\nLLDP=yes\n"); got != f.recv {
					t.Errorf("%s: LLDP=yes present=%v, want %v\n%s", f.file, got, f.recv, txt)
				}
				if got := strings.Contains(txt, "\nEmitLLDP=nearest-bridge\n"); got != f.send {
					t.Errorf("%s: EmitLLDP present=%v, want %v\n%s", f.file, got, f.send, txt)
				}
				if f.recv || f.send {
					rqOrder(t, f.file, txt, "[Network]", "LLDP", "[Link]")
				}
				if strings.Contains(txt, "LLDP=no") || strings.Contains(txt, "EmitLLDP=yes") {
					t.Errorf("%s: unexpected LLDP value\n%s", f.file, txt)
				}
			}
		})
	}
}

// TestNetwork_RLINK14_NoLLDPOnVlanOrSharedWan: a link that sits on a VLAN gets no LLDP lines, and the shared-WAN underlay keeps LLDP=no and
// EmitLLDP=no whatever the top-level key says (R-LINK-14).
func TestNetwork_RLINK14_NoLLDPOnVlanOrSharedWan(t *testing.T) {
	on := func(s string) string {
		return strings.Replace(s, "hostname:", "lldp: {enabled: true, advertise: true}\nhostname:", 1)
	}
	p := rqPlanEdit(t, "gateway-vlan", func(s string) string { return on("schema_version: 2\n" + s) })
	for _, f := range p.Files {
		if strings.HasSuffix(f.Path, ".network") && strings.Contains(f.Content, "Name=v") && strings.Contains(f.Content, "LLDP=yes") {
			t.Errorf("%s: a VLAN device got LLDP\n%s", f.Path, f.Content)
		}
	}
	p = rqPlanEdit(t, "gateway-ha-shared-wan", on)
	underlay := false
	for _, f := range p.Files {
		if strings.Contains(f.Content, "LLDP=no") {
			underlay = true
			if strings.Contains(f.Content, "LLDP=yes") || strings.Contains(f.Content, "EmitLLDP=nearest-bridge") {
				t.Errorf("%s: the shared-WAN underlay says both\n%s", f.Path, f.Content)
			}
		}
	}
	if !underlay {
		t.Error("no shared-WAN underlay file with LLDP=no")
	}
}

// TestNetwork_RLINK14_WanAdvertiseRendersEmit: `wan.lldp.advertise: true` is accepted and renders EmitLLDP=nearest-bridge on the WAN .network (Q-LINK-2 amendment).
func TestNetwork_RLINK14_WanAdvertiseRendersEmit(t *testing.T) {
	p := rqPlanEdit(t, "gateway-ha-vpn", func(s string) string {
		return strings.Replace(s, "wan:\n", "wan:\n  lldp: {advertise: true}\n", 1)
	})
	if txt := rqFile(t, p, "/etc/systemd/network/10-dmz-wan.network"); !strings.Contains(txt, "\nEmitLLDP=nearest-bridge\n") || strings.Contains(txt, "\nLLDP=yes\n") {
		t.Errorf("WAN advertise must render EmitLLDP only\n%s", txt)
	}
}
