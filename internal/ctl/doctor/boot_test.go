// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/boothealth"
)

// R-DOC-8 (Q-ALERT-2): the doctor's boot section shows the stages, each finding at the level its severity gives with what to do, and the notes; a boot that is
// still starting says so, and no boot function skips the section.
func TestCheckBoot_RDOC8_StagesFindingsAndNotes(t *testing.T) {
	r := &boothealth.Report{Virt: "kvm", Stages: map[string]float64{"kernel": 2, "userspace": 40, "pre_networkd": 33.4, "online_after_networkd": 1.3, "total": 42},
		Findings: []boothealth.Finding{
			{ID: "AL-BOOT-4", Subject: "kea-dhcp4.service", Severity: "critical", Text: "kea-dhcp4.service failed during startup", Do: "journalctl -b -u kea-dhcp4.service"},
			{ID: "AL-BOOT-2", Subject: "boot", Severity: "warning", Text: "the kernel saw the machine stall", Do: "the hypervisor host"},
			{ID: "AL-BOOT-6", Subject: "boot", Severity: "info", Text: "systemd-networkd started 33.4 s into userspace", Do: "the units named"}},
		Notes: []string{"ldconfig.service (8.0 s): the first boot after a package change"}}
	cases := []struct {
		name string
		env  Env
		want []string // level/alert per line
	}{
		{"a report", Env{Boot: func() *boothealth.Report { return r }}, []string{"ok/", "defect/AL-BOOT-4", "warn/AL-BOOT-2", "ok/AL-BOOT-6", "ok/"}},
		{"still starting", Env{Boot: func() *boothealth.Report { return nil }}, []string{"ok/"}},
		{"no boot check", Env{}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := checkBoot(c.env)
			var got []string
			for _, f := range fs {
				got = append(got, string(f.Level)+"/"+f.Alert)
			}
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Fatalf("got %v, want %v: %+v", got, c.want, fs)
			}
		})
	}
	fs := checkBoot(Env{Boot: func() *boothealth.Report { return r }})
	if !strings.Contains(fs[0].Text, "online after networkd 1.3 s") || !strings.Contains(fs[0].Text, "(kvm)") || !strings.Contains(fs[1].Text, "; do: journalctl") ||
		fs[4].Check != "boot.note" {
		t.Fatalf("%+v", fs)
	}
}
