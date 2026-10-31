// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"strings"
	"testing"
)

// R-APPLY-22, Q-HA-5. TestSiteReplay_RAPPLY22_QHA5: after the ha and vpn components the apply hands the current VRRP state to every
// namespace with a gated site peer, and does nothing for a plan without one or in check mode.
func TestSiteReplay_RAPPLY22_QHA5(t *testing.T) {
	const reload = "dmz-vpn@s2s.service"
	for _, tc := range []struct {
		name  string
		x     Extras
		check bool
		want  bool
	}{
		{"gated namespace", Extras{HASiteNS: []string{"s2s"}}, false, true},
		{"no gated peer", Extras{}, false, false},
		{"check mode", Extras{HASiteNS: []string{"s2s"}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, run := newEnv(t, stub(), tc.x, func(o *Options) { o.Check = tc.check; o.ManageServices = true })
			apply(t, e)
			got := false
			for _, c := range run.Log {
				got = got || (strings.Contains(c, "reload "+reload) && strings.Contains(c, "/run/dmz/ha.state"))
			}
			if got != tc.want {
				t.Errorf("replay ran = %v, want %v", got, tc.want)
			}
		})
	}
}
