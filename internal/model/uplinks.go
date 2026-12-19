// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
)

// resolveUplinks reads `uplinks` and the WAN's `tier` and `check` from a validated document (R-MWAN-1, R-MWAN-2); nil without uplinks.
func resolveUplinks(cfg dict, wan *Wan) []*Uplink {
	list := items(cfg, "uplinks")
	if len(list) == 0 {
		return nil
	}
	w := sub(cfg, "wan")
	wan.Tier = int(i64(getd(w, "tier", int64(mwan.WanTier))))
	wan.Check, _ = mwan.DecodeCheck("wan.check", get(w, "check"))
	out := make([]*Uplink, 0, len(list))
	for _, x := range list {
		d := x.(dict)
		u := &Uplink{Link: physLink(d, ""), Tier: int(i64(getd(d, "tier", int64(mwan.UplinkTier))))}
		u.DHCP = pyEqStr(get(d, "address"), "dhcp")
		if !u.DHCP {
			a := iface4(get(d, "address"))
			u.Addr = &a
		}
		u.Gateway = optIP4(get(d, "gateway"))
		u.DHCPServers = addrs4(items(d, "dhcp_servers"))
		u.Check, _ = mwan.DecodeCheck("check", get(d, "check"))
		out = append(out, u)
	}
	return out
}

// AddrIface is the interface a rule naming a WAN-side address belongs on (R-MWAN-5): the uplink whose static address it is, otherwise wan.
func (m *Model) AddrIface(a netip.Addr, wan string) string {
	for _, u := range m.Uplinks {
		if u.Addr != nil && u.Addr.Addr == a {
			return u.Name
		}
	}
	return wan
}
