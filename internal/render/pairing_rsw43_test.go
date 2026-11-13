// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func keaService(p *plan.Plan) (plan.Service, bool) {
	for _, s := range p.Services {
		if s.Name == "kea-dhcp4.service" {
			return s, true
		}
	}
	return plan.Service{}, false
}

// R-SW-43, Q-HA-28 (Z): before the pair is paired Kea HA and conntrackd use the HA address and the native ports are open; once the overlay is active they
// use the inner addresses of R-SW-39 and the native tcp 8000 and udp 3780 rules are gone (ssh stays).
func TestOverlay_RSW43_InnerAddressesOnceActive(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		for _, paired := range []bool{false, true} {
			m := llModel(t, role, "")
			if paired {
				activate(m)
			}
			o := m.Ha.Overlay
			p := Render(m)
			kea, _ := fileText(p, "/etc/kea/kea-dhcp4.conf")
			ct, _ := fileText(p, paths.ConntrackdConf)
			nft, _ := fileText(p, paths.NftFile)
			hold, _ := fileText(p, paths.NftHold)
			haURL := func(a string) string { return `"http://` + a + `:8000/"` }
			inner := func(a any) string { return `"http://[` + a.(interface{ String() string }).String() + `]:8000/"` }
			want := map[string]bool{ // text -> must be present
				haURL(m.Ha.Link.Addr.Addr.String()): !paired,
				haURL(m.Ha.Peer.String()):           !paired,
				inner(o.Self):                       paired,
				inner(o.Peer):                       paired,
			}
			for s, in := range want {
				if strings.Contains(kea, s) != in {
					t.Errorf("%s paired=%v: kea has %s = %v, want %v", role, paired, s, !in, in)
				}
			}
			for _, c := range []struct {
				text, what string
				present    bool
			}{
				{ct, "UDP {\n        IPv4_address " + m.Ha.Link.Addr.Addr.String() + "\n", !paired},
				{ct, "IPv4_Destination_Address " + m.Ha.Peer.String(), !paired},
				{ct, "Interface " + m.Ha.Link.Name, !paired},
				{ct, "IPv6_address " + o.Self.String() + "\n", paired},
				{ct, "IPv6_Destination_Address " + o.Peer.String() + "\n", paired},
				{ct, "Interface " + o.Iface, paired},
				{nft, "udp dport 3780 accept", !paired},
				{nft, "{ 22, 8000 }", !paired},
				{nft, "ip saddr " + m.Ha.Peer.String() + " tcp dport 22 accept", paired},
				{hold, "udp dport 3780 accept", false},
			} {
				if strings.Contains(c.text, c.what) != c.present {
					t.Errorf("%s paired=%v: %q present=%v, want %v", role, paired, c.what, !c.present, c.present)
				}
			}
			if paired && strings.Contains(nft, "dport 8000") {
				t.Errorf("%s: the Kea HA port is still open on the HA link once paired", role)
			}
		}
	}
}

// R-SW-43, Q-HA-28 (Z): the standby's Kea is held out of service (configured, not running, never restarted by a handler) until the pair is paired, so a
// new pair serves DHCP from the primary only. A model nobody resolved against a host (the goldens) holds nothing.
func TestHold_RSW43_UnpairedStandbyKeaIsStopped(t *testing.T) {
	for _, c := range []struct {
		name      string
		role      string
		consulted bool
		paired    bool
		state     string
		restart   bool
	}{
		{"standby, host state read, unpaired", "secondary", true, false, "stopped", false},
		{"standby, paired", "secondary", true, true, "started", true},
		{"primary, unpaired: serves alone", "primary", true, false, "started", true},
		{"standby, model never attached (goldens)", "secondary", false, false, "started", true},
	} {
		m := llModel(t, c.role, "")
		m.Ha.Overlay.Consulted = c.consulted
		if c.paired {
			activate(m)
		}
		p := Render(m)
		s, ok := keaService(p)
		if !ok || s.State == nil || *s.State != c.state || !s.Enabled {
			t.Errorf("%s: kea service %+v", c.name, s)
		}
		f := p.File("/etc/kea/kea-dhcp4.conf")
		if f == nil {
			t.Fatalf("%s: no Kea config: the held standby is still configured", c.name)
		}
		restarts := false
		for _, n := range f.Notify {
			restarts = restarts || n == "restart kea"
		}
		if restarts != c.restart {
			t.Errorf("%s: restart handler %v, want %v", c.name, restarts, c.restart)
		}
	}
}
