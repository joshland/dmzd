// SPDX-License-Identifier: GPL-2.0-only

package model

// PD is LAN IPv6 by DHCPv6 prefix delegation (schema v2, Q-FEAT-3): the WAN asks for a /Hint prefix and each listed zone gets the /64 at SubnetID.
type PD struct {
	Hint  int64     `json:"hint"`
	Zones []*PDZone `json:"zones"`
}

// PDZone is one LAN zone that takes a /64 of the delegated prefix.
type PDZone struct {
	Zone     string `json:"zone"`
	SubnetID int64  `json:"subnet_id"`
	Dns      bool   `json:"dns"` // announce this box as the resolver (RDNSS)
}

// PDFor is the delegation settings of a LAN zone, or nil.
func (m *Model) PDFor(l *Lan) *PDZone {
	if m.PD == nil {
		return nil
	}
	for _, z := range m.PD.Zones {
		if z.Zone == l.Zone {
			return z
		}
	}
	return nil
}

func resolvePD(cfg dict) *PD {
	p, ok := get(cfg, "ipv6_pd").(dict)
	if !ok || !truthy(get(p, "enabled")) {
		return nil
	}
	out := &PD{Hint: i64(getd(p, "hint", int64(56)))}
	zones, _ := get(p, "zones").(dict)
	for _, k := range zones.Keys() {
		z, _ := zones.Get(k)
		zd := z.(dict)
		out.Zones = append(out.Zones, &PDZone{Zone: str(k), SubnetID: i64(get(zd, "subnet_id")), Dns: truthy(getd(zd, "dns", true))})
	}
	return out
}
