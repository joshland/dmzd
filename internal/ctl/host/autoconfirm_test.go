// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-CLI-72: the confirm enables and starts dmzd.service; a failure is reported and never undoes the confirm.
func TestConfirm_RCLI72_EnablesDmzd(t *testing.T) {
	for _, tc := range []struct {
		name       string
		enableFail bool
		errHas     string
	}{
		{"dmzd starts", false, ""},
		{"dmzd does not start: a note, the confirm stands", true, "systemctl status dmzd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
			if tc.enableFail {
				e.run.On(`^systemctl enable --now dmzd.service`, apply.Result{Code: 1, Stderr: "boom"})
			}
			if rc := e.ctl("confirm"); rc != 0 {
				t.Fatalf("confirm: rc %d %s", rc, e.err)
			}
			log := strings.Join(e.run.Log, "\n")
			if !strings.Contains(log, "systemctl enable --now dmzd.service") {
				t.Errorf("the confirm enables and starts dmzd:\n%s", log)
			}
			if !strings.Contains(log, "systemctl mask NetworkManager.service") || !strings.Contains(e.out.String(), "Confirmed") {
				t.Errorf("the confirm itself is not undone:\n%s\n%s", log, e.out)
			}
			if tc.errHas != "" && !strings.Contains(e.err.String(), tc.errHas) {
				t.Errorf("stderr lacks %q: %s", tc.errHas, e.err)
			}
		})
	}
}

// R-CLI-71: the detached unit gets the auto-confirm flag and the journal switched on; without the flag the argv is what it was.
func TestTakeover_RCLI71_AutoConfirmReachesTheUnit(t *testing.T) {
	for _, auto := range []bool{true, false} {
		e := detachEnv(t)
		playUnit(e, StDone, "ok\n")
		args := []string{"takeover", "--window", "5"}
		if auto {
			args = append(args, "--auto-confirm")
		}
		if rc := e.ctl(args...); rc != 0 {
			t.Fatalf("rc %d\n%s", rc, e.err)
		}
		run := strings.Join(e.run.Ran("systemd-run --unit=dmz-takeover-run"), "\n")
		if got := strings.Contains(run, "--setenv=DMZ_JOURNAL=1") && strings.Contains(run, "host takeover --internal-run --window 5 --auto-confirm"); got != auto {
			t.Errorf("auto-confirm %v: systemd-run argv %q", auto, run)
		}
	}
}
