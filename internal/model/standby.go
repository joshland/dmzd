// SPDX-License-Identifier: GPL-2.0-only

package model

// StandbyRoute reports whether a node gives itself a default route through the LAN VIP while standby (R-SW-35, Q-HA-4, Q-HA-44): a schema 2 document with a shared WAN
// and a LAN VIP. The renderers of the antispoof rules and of wan.sh agree on it through this one test.
func (m *Model) StandbyRoute() bool {
	return m != nil && m.V2 && m.Ha != nil && m.Ha.Shared != nil && m.Ha.VipLan.Addr.IsValid() && len(m.Lans) > 0
}
