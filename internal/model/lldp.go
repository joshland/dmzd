// SPDX-License-Identifier: GPL-2.0-only

package model

// LLDPLinks are the names of the interfaces on which networkd receives LLDP under this configuration (R-LINK-14, R-LINK-16): the WAN, every LAN zone and
// the HA link whose own or inherited `lldp.enabled` is true and that sit on a physical NIC (not on a VLAN or other declared device, not a shared-WAN
// underlay), then the declared ethernet links that carry no interface of their own (the `10-dmz-link-*` files), which only the top-level default reaches.
// The order is the file order; a name is listed once. A bond or bridge member matched in place has no name and is not listed.
func (m *Model) LLDPLinks() []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	physical := func(l Link) bool { return l.Via == nil || *l.Via == "" }
	carried := map[string]bool{}
	note := func(l Link) {
		if l.Via != nil && *l.Via != "" {
			carried[*l.Via] = true
		}
	}
	if m.Wan != nil {
		note(m.Wan.Link)
		if physical(m.Wan.Link) && !(m.Ha != nil && m.Ha.Shared != nil) {
			if recv, _ := m.LLDPFor(m.Wan.Link, true); recv {
				add(m.Wan.Name)
			}
		}
	}
	for _, l := range m.Lans {
		if l == nil {
			continue
		}
		note(l.Link)
		if physical(l.Link) {
			if recv, _ := m.LLDPFor(l.Link, false); recv {
				add(l.Name)
			}
		}
	}
	if m.Ha != nil {
		note(m.Ha.Link)
		if physical(m.Ha.Link) {
			if recv, _ := m.LLDPFor(m.Ha.Link, false); recv {
				add(m.Ha.Link.Name)
			}
		}
	}
	if recv, _ := m.LLDPFor(Link{}, false); recv {
		for _, l := range m.Links {
			if l.Kind == "ethernet" && !carried[l.Name] {
				add(l.Name)
			}
		}
	}
	return out
}
