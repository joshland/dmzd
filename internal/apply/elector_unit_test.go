// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"io"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-APPLY-19, R-SPLIT-11: a recreated HA link restarts the unit that holds the VIPs: keepalived, or on a split node (whose plan disables
// keepalived) the guard, never keepalived there (try-restart of a stopped keepalived would do nothing, and the guard's sockets are bound to the link).
func TestEngine_RSPLIT11_RecreatedHALinkRestartsTheElector(t *testing.T) {
	for _, c := range []struct {
		name string
		svc  []plan.Service
		want string
	}{
		{"vip pair", []plan.Service{{Name: "keepalived.service", Enabled: true}}, "keepalived.service"},
		{"split", []plan.Service{{Name: "keepalived.service", Enabled: false}, {Name: "dmz-ha-guard.service", Enabled: true}}, "dmz-ha-guard.service"},
		{"none listed", nil, "keepalived.service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := New(Options{}, nil, nil, Input{Plan: &plan.Plan{Services: c.svc}}, io.Discard)
			if got := e.electorUnit(); got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
		})
	}
}
