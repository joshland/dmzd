// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

const (
	sysV1   = "# dmzd.\nnet.ipv4.ip_forward = 1\n"
	sysSect = "# dmzd.\nnet.ipv4.ip_forward = 1\n# sysctl section (Q-CFG-4): tunable keys\n-net.core.rmem_max = 4194304\n-net.core.wmem_max = 212992\n"
)

func sysPlan(content string) *plan.Plan {
	p := &plan.Plan{}
	if content != "" {
		p.AddFile(sysctlFile, content, plan.Component("network"), plan.Notify("reload sysctl"))
	}
	p.Own(sysctlFile)
	return p
}

// TestSysctlApply_QCFG4: the previous state is the file on disk; the apply writes the default of tunable keys that left it, records dangerous
// kernel values before the first override, restores them on removal, and says so when no record exists.
func TestSysctlApply_QCFG4(t *testing.T) {
	dang := sysSect + "# dangerous overrides (Q-CFG-4): the admin takes the risk\n-net.ipv4.tcp_ecn = 0\n"
	tests := []struct {
		name      string
		old, new  string
		record    string // existing record file
		wantRan   []string
		wantNot   []string
		wantNote  string
		wantRec   string // substring of the record after the apply ("" = no check)
		wantNoRec bool
	}{
		{name: "section removed: defaults for exactly the written keys", old: sysSect, new: sysV1,
			wantRan: []string{"sysctl -e -w net.core.rmem_max=212992 net.core.wmem_max=212992"}, wantNote: "restore net.core.rmem_max to its default 212992"},
		{name: "one entry removed", old: sysSect, new: strings.Replace(sysSect, "-net.core.wmem_max = 212992\n", "", 1),
			wantRan: []string{"sysctl -e -w net.core.wmem_max=212992"}, wantNot: []string{"rmem_max=212992"}},
		{name: "dangerous recorded before the first override", old: sysSect, new: dang,
			wantRan: []string{"sysctl -n net.ipv4.tcp_ecn"}, wantRec: "net.ipv4.tcp_ecn"},
		{name: "dangerous removed: recorded value written back, record deleted", old: dang, new: sysSect,
			record: `{"net.ipv4.tcp_ecn":"2"}`, wantRan: []string{"sysctl -e -w net.ipv4.tcp_ecn=2"}, wantNote: "recorded before the override", wantNoRec: true},
		{name: "dangerous removed without a record: nothing written, plan note", old: dang, new: sysSect,
			wantNot: []string{"sysctl -e -w"}, wantNote: "no kernel value was ever recorded"},
		{name: "v1 on both sides: as before", old: sysV1, new: sysV1, wantNot: []string{"sysctl -e -w", "sysctl -n"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, fsys, run := newEnv(t, sysPlan(tc.new), Extras{}, nil)
			run.On(`^sysctl -n net.ipv4.tcp_ecn`, Result{Stdout: "2\n"})
			fsys.Put(sysctlFile, tc.old, 0o644)
			if tc.record != "" {
				fsys.Put(sysctlRecordFile, tc.record, 0o600)
			}
			r := apply(t, e)
			for _, w := range tc.wantRan {
				if len(run.Ran(w)) == 0 {
					t.Errorf("missing %q in %v", w, run.Log)
				}
			}
			for _, w := range tc.wantNot {
				if len(run.Ran(w)) != 0 {
					t.Errorf("unexpected %q in %v", w, run.Log)
				}
			}
			if tc.wantNote != "" && !strings.Contains(strings.Join(r.Sysctl, "\n"), tc.wantNote) {
				t.Errorf("plan note %q missing in %v", tc.wantNote, r.Sysctl)
			}
			rec, ok := fsys.Content(sysctlRecordFile)
			if tc.wantRec != "" && !strings.Contains(rec, tc.wantRec) {
				t.Errorf("record = %q, want %q", rec, tc.wantRec)
			}
			if tc.wantNoRec && ok {
				t.Errorf("record not deleted: %q", rec)
			}
			// the restore comes after sysctl --system
			if i, j := run.Index("sysctl -e -p /etc/sysctl.d/90-dmz.conf"), run.Index("sysctl -e -w"); i >= 0 && j >= 0 && j < i {
				t.Errorf("restore before --system: %v", run.Log)
			}
		})
	}
}

// TestSysctlLater_QCFG4_UnchangedKeysAreNotRewritten: a link the guard creates between the apply's two looks (wan0 on the active node of a shared-WAN pair) already
// carries the values; the second apply must write nothing and report no change (F.M.C2, run 393: "wrote the per-interface keys of the new links: ...wan0...").
func TestSysctlLater_QCFG4_UnchangedKeysAreNotRewritten(t *testing.T) {
	content := sysSect + "-net.ipv6.conf.wan0.accept_ra = 0\n"
	e, _, run := newEnv(t, sysPlan(content), Extras{}, nil)
	run.On(`^ip link show dev wan0`, Result{Code: 1}, Result{}) // missing at the first look, there when the later step looks
	run.On(`^sysctl -n net.ipv6.conf.wan0.accept_ra`, Result{Stdout: "0\n"})
	r := apply(t, e)
	if got := run.Ran("sysctl -e -w"); len(got) != 0 {
		t.Errorf("a key already at its value was written again: %v", got)
	}
	for _, c := range r.Changes {
		if strings.Contains(c, "per-interface keys of the new links") {
			t.Errorf("reported a change for keys already in place: %q", c)
		}
	}
}

// TestSysctlLater_RAPPLY62_SharedWanStandbyCheckAgreesWithApply is report-83: on a shared-WAN standby wan0 is absent by design (the peer holds the WAN), so
// `apply --check` must not predict its per-interface keys (it said "would write ... wan0 ..." and changed=1 while the apply wrote nothing) and the apply
// must not write them; another missing link (one the apply creates) is still predicted.
func TestSysctlLater_RAPPLY62_SharedWanStandbyCheckAgreesWithApply(t *testing.T) {
	content := sysSect + "-net.ipv4.conf.wan0.arp_ignore = 1\n-net.ipv6.conf.wan0.disable_ipv6 = 1\n-net.ipv6.conf.vlan20.accept_ra = 0\n"
	for _, tc := range []struct {
		name  string
		check bool
	}{{"check", true}, {"apply", false}} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, run := newEnv(t, sysPlan(content), Extras{SharedWan: "wan0"}, func(o *Options) { o.Check = tc.check })
			run.On(`^ip link show dev wan0`, Result{Code: 1})
			run.On(`^ip link show dev vlan20`, Result{Code: 1}, Result{}) // a new link: missing at the first look, made by the apply
			r := apply(t, e)
			all := strings.Join(r.Changes, "\n")
			if strings.Contains(all, "wan0") {
				t.Errorf("the absent shared WAN's keys are predicted or written: %v", r.Changes)
			}
			for _, w := range run.Ran("sysctl -e -w") {
				if strings.Contains(w, "wan0") {
					t.Errorf("wan0's keys written: %s", w)
				}
			}
			if !strings.Contains(all, "net.ipv6.conf.vlan20.accept_ra=0") {
				t.Errorf("the new link's key is not predicted or written: %v", r.Changes)
			}
			if !strings.Contains(strings.Join(r.Sysctl, "\n"), "the per-interface keys of wan0 (2) are not written: the link is absent on this node, the peer holds the shared WAN") {
				t.Errorf("no note on wan0: %v", r.Sysctl)
			}
		})
	}
}

// TestSysctlLater_QCFG4: per-interface keys of interfaces missing at the first run are written once after the links are up.
func TestSysctlLater_QCFG4(t *testing.T) {
	content := sysSect + "-net.ipv6.conf.ha0.accept_ra = 0\n-net.ipv6.conf.wan0.accept_ra = 0\n"
	e, _, run := newEnv(t, sysPlan(content), Extras{}, nil)
	run.On(`^ip link show dev ha0`, Result{Code: 1}, Result{}) // missing at the first look, up when the later step looks
	r := apply(t, e)
	got := run.Ran("sysctl -e -w")
	if len(got) != 1 || !strings.Contains(got[0], "net.ipv6.conf.ha0.accept_ra=0") || strings.Contains(got[0], "wan0") {
		t.Errorf("late step = %v", got)
	}
	if len(r.Sysctl) == 0 {
		t.Errorf("no plan note")
	}
	// a link that is still missing after the apply (wan0 on a standby) writes nothing and reports no change (run 100, L.apply.second)
	e, _, run = newEnv(t, sysPlan(content), Extras{}, nil)
	run.On(`^ip link show dev ha0`, Result{Code: 1})
	run.On(`^ip link show dev wan0`, Result{Code: 1})
	apply(t, e)
	if got := run.Ran("sysctl -e -w"); len(got) != 0 {
		t.Errorf("keys of a missing link written: %v", got)
	}
	// no per-interface keys: no extra step
	e, _, run = newEnv(t, sysPlan(sysSect), Extras{}, nil)
	apply(t, e)
	if len(run.Ran("sysctl -e -w")) != 0 {
		t.Errorf("extra step without per-interface keys: %v", run.Log)
	}
}
