// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"
)

// R-CLI-55: the daemon's manager takes a point before an apply and one at the confirm.
func TestManager_RCLI55_PointsBeforeApplyAndAtConfirm(t *testing.T) {
	m, fsys, _, _ := newMgr(t)
	var got []string
	m.Points = func(reason string) { got = append(got, reason) }
	in := Input{Plan: mgrPlan("a")}
	p, _, err := m.Apply(context.Background(), in, "d", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "apply" {
		t.Fatalf("points after the apply: %v", got)
	}
	fsys.Put("/etc/dmz/gateway.yml", "a: 1\n", 0o644)
	if err := m.Confirm(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "apply,confirm" {
		t.Errorf("points after the confirm: %v", got)
	}
}

// R-CLI-55: a refused apply (one is pending) takes no point.
func TestManager_RCLI55_RefusedApplyTakesNoPoint(t *testing.T) {
	m, _, _, _ := newMgr(t)
	n := 0
	m.Points = func(string) { n++ }
	in := Input{Plan: mgrPlan("a")}
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err == nil {
		t.Fatal("the second apply must be refused")
	}
	if n != 1 {
		t.Errorf("%d points", n)
	}
}
