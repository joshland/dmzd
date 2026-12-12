// SPDX-License-Identifier: GPL-2.0-only

package api

import "git.ashbyte.com/Firewallers/dmzd/internal/garp"

// WanAnnounceTarget is the target of the daemon's carrier watch (R-NET-15, Q-NET-10): the WAN device and the static addresses model.AnnounceAddrs gives; empty when
// the configuration cannot be read or there is nothing to announce (a DHCP or shared WAN, a split pair, wan.suppress_garp).
func (s *Service) WanAnnounceTarget() garp.Target {
	m, err := s.currentModel()
	if err != nil || m.Wan == nil {
		return garp.Target{}
	}
	a := m.AnnounceAddrs()
	if len(a) == 0 {
		return garp.Target{}
	}
	return garp.Target{Dev: m.Wan.Name, Addrs: a}
}
