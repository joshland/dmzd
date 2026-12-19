// SPDX-License-Identifier: GPL-2.0-only

package api

import "git.ashbyte.com/Firewallers/dmzd/internal/mwansel"

// UplinkTargets are the multi-WAN members of the configuration on disk (multiwan.md section 3); nil without uplinks or without a valid document.
func (s *Service) UplinkTargets() []mwansel.Target {
	m, err := s.currentModel()
	if err != nil {
		return nil
	}
	return mwansel.Targets(m)
}
