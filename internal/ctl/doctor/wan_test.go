// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

// R-ALERT-10, R-ALERT-11: the doctor shows AL-WAN-2 and AL-NET-9 at once as defects, ok lines otherwise, and nothing when a check is skipped.
func TestDoctor_RALERT10_RALERT11_Lines(t *testing.T) {
	m := &model.Model{}
	lease := func(f alerts.WANLease, ok bool) Env {
		return Env{WANLease: func(*model.Model) (alerts.WANLease, bool) { return f, ok }}
	}
	for _, tc := range []struct {
		name  string
		env   Env
		level Level
		alert string
	}{
		{"no lease on the holder", lease(alerts.WANLease{Wan: "wan0", Holder: true}, true), Defect, "AL-WAN-2"},
		{"lease", lease(alerts.WANLease{Wan: "wan0", Holder: true, Lease: true}, true), OK, ""},
		{"standby", lease(alerts.WANLease{Wan: "wan0"}, true), OK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := checkWANLease(tc.env, m)
			if len(fs) != 1 || fs[0].Level != tc.level || fs[0].Alert != tc.alert || fs[0].Check != "wan.lease" {
				t.Errorf("%+v", fs)
			}
		})
	}
	if fs := checkWANLease(lease(alerts.WANLease{}, false), m); len(fs) != 0 {
		t.Errorf("a static WAN: %+v", fs)
	}
	dup := func(ds []alerts.Duplicate, probed bool) Env {
		return Env{Duplicates: func(*model.Model) ([]alerts.Duplicate, bool) { return ds, probed }}
	}
	if fs := checkDuplicates(dup([]alerts.Duplicate{{Addr: "10.20.0.1", Iface: "lan0", MAC: "52:54:00:bb:00:02"}}, true), m); len(fs) != 1 || fs[0].Level != Defect || fs[0].Alert != "AL-NET-9" {
		t.Errorf("duplicate: %+v", fs)
	}
	if fs := checkDuplicates(dup(nil, true), m); len(fs) != 1 || fs[0].Level != OK {
		t.Errorf("none: %+v", fs)
	}
	if fs := checkDuplicates(dup(nil, false), m); len(fs) != 0 {
		t.Errorf("--no-probe: %+v", fs)
	}
	if fs := checkDuplicates(Env{}, m); len(fs) != 0 {
		t.Errorf("skipped: %+v", fs)
	}
}

// R-ALERT-14: the wan.monitor doctor line: a defect when no target answers, a warning when some do not, quiet when the pinger is off.
func TestDoctor_RALERT14_UplinkLine(t *testing.T) {
	on := &model.Model{Wan: &model.Wan{Link: model.Link{Name: "wan0"}, Monitor: &wanmon.Config{Targets: []string{"gateway"}, DownAfter: time.Minute}}}
	env := func(ts []alerts.UplinkTarget, ok bool) Env {
		return Env{Uplink: func(*model.Model) ([]alerts.UplinkTarget, bool) { return ts, ok }}
	}
	up, down := alerts.UplinkTarget{Kind: "gateway", Addr: "198.51.100.1", Up: true}, alerts.UplinkTarget{Kind: "public", Addr: "1.1.1.1"}
	for _, tc := range []struct {
		name  string
		ts    []alerts.UplinkTarget
		level Level
		alert string
	}{
		{"all answer", []alerts.UplinkTarget{up}, OK, ""},
		{"some answer", []alerts.UplinkTarget{up, down}, Warn, ""},
		{"none answers", []alerts.UplinkTarget{down}, Defect, "AL-WAN-4"},
		{"nothing resolves", nil, Warn, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := checkUplink(env(tc.ts, true), on)
			if len(fs) != 1 || fs[0].Level != tc.level || fs[0].Alert != tc.alert || fs[0].Check != "wan.monitor" {
				t.Errorf("%+v", fs)
			}
		})
	}
	if fs := checkUplink(env([]alerts.UplinkTarget{down}, true), &model.Model{}); len(fs) != 0 {
		t.Errorf("pinger off: %+v", fs)
	}
	if fs := checkUplink(env(nil, false), on); len(fs) != 0 {
		t.Errorf("not probed: %+v", fs)
	}
}
