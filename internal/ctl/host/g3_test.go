// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func addAccount(e *env, names ...string) {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":x:1001:1001::/home/" + n + ":/bin/sh\n")
	}
	_ = os.WriteFile(filepath.Join(e.root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"+b.String()), 0o644)
}

func confirmable(e *env) {
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl cat NetworkManager`, apply.Result{Code: 1})
}

// R-SEC-44: a confirm that worked arms the removal of the installer and probe logins with a 2 minute delay; it never calls userdel itself.
func TestConfirm_RSEC44_SchedulesTheRemovalOfBothAccounts(t *testing.T) {
	e := newEnv(t)
	confirmable(e)
	addAccount(e, "installer", "probe")
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	for _, w := range []string{"--unit=dmz-installer-expire --on-active=120s", "dmzctl installer disable", "--unit=dmz-probe-expire --on-active=120s", "dmzctl probe disable"} {
		if !strings.Contains(strings.Join(e.run.Log, "\n"), w) {
			t.Errorf("no %q in\n%s", w, strings.Join(e.run.Log, "\n"))
		}
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "userdel") {
		t.Error("userdel must not run synchronously")
	}
	if !strings.Contains(e.out.String(), "the installer and probe logins are removed in 2 minutes (R-SEC-44)") {
		t.Errorf("no line:\n%s", e.out)
	}
}

func TestConfirm_RSEC44_OnlyTheAccountThatExists(t *testing.T) {
	e := newEnv(t)
	confirmable(e)
	addAccount(e, "probe")
	e.ctl("confirm")
	log := strings.Join(e.run.Log, "\n")
	if strings.Contains(log, "dmz-installer-expire") || !strings.Contains(log, "dmz-probe-expire") {
		t.Errorf("log:\n%s", log)
	}
}

func TestConfirm_RSEC44_SilentWithoutAccounts(t *testing.T) {
	e := newEnv(t)
	confirmable(e)
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemd-run") || strings.Contains(e.out.String()+e.err.String(), "R-SEC-44") {
		t.Errorf("must be silent:\n%s\n%s\n%v", e.out, e.err, e.run.Log)
	}
}

func TestConfirm_RSEC44_FailedArmWarnsAndKeepsExitZero(t *testing.T) {
	e := newEnv(t)
	confirmable(e)
	addAccount(e, "installer")
	e.run.On(`^systemd-run --unit=dmz-installer-expire`, apply.Result{Err: errors.New("boom")})
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if !strings.Contains(e.out.String(), "dmzctl installer disable") || strings.Contains(e.out.String(), "removed in 2 minutes") {
		t.Errorf("warning expected:\n%s", e.out)
	}
}

func TestConfirm_RSEC44_RefusedConfirmSchedulesNothing(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
	addAccount(e, "installer", "probe")
	if rc := e.ctl("confirm"); rc == 0 {
		t.Fatal("must refuse")
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemd-run") {
		t.Error("nothing may be scheduled")
	}
}

// R-CLI-54: the rollback script ends by writing rolled-back (and the time) into the status file, with plain sh and sed, and tolerates its absence.
func TestRollbackScript_RCLI54_RewritesTheStatusFile(t *testing.T) {
	if !strings.Contains(statusRolledBack, "-f \"$STATUS\"") || strings.Contains(statusRolledBack, "jq") {
		t.Fatalf("script text:\n%s", statusRolledBack)
	}
	for _, tc := range []struct{ name, in string }{
		{"done, no finished", "{\n  \"state\": \"done\",\n  \"started\": \"2026-10-30T12:00:00Z\",\n  \"log\": \"x\"\n}\n"},
		{"running with finished", "{\n  \"state\": \"running\",\n  \"started\": \"s\",\n  \"finished\": \"2026-10-30T12:00:05Z\",\n  \"log\": \"x\"\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			f := filepath.Join(d, "status.json")
			_ = os.WriteFile(f, []byte(tc.in), 0o644)
			sh := strings.Replace(statusRolledBack, StatusFile, f, 1)
			if out, err := exec.Command("sh", "-c", sh).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			b, _ := os.ReadFile(f)
			s := string(b)
			if !strings.Contains(s, `"state": "rolled-back"`) || strings.Count(s, `"finished"`) != 1 || strings.Contains(s, "2026-10-30T12:00:05Z") || !strings.Contains(s, `"started"`) {
				t.Errorf("result:\n%s", s)
			}
		})
	}
	// no file: no error, no file
	f := filepath.Join(t.TempDir(), "none.json")
	if out, err := exec.Command("sh", "-c", strings.Replace(statusRolledBack, StatusFile, f, 1)).CombinedOutput(); err != nil || len(out) != 0 {
		t.Errorf("absent file: %v %s", err, out)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("file must not appear")
	}
}

// R-CLI-54: the takeover's script carries the status part, and `host status` / confirm know the new states.
// R-CLI-54: the takeover's script ends with the status rewrite.
func TestTakeover_RCLI54_WrittenScriptRunsTheStatusRewriteBeforeItsFinalExit(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("takeover"); rc != 0 {
		t.Fatalf("takeover: rc %d\n%s", rc, e.err)
	}
	b, err := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh"))
	// the live-address part ends the script with `exit $RC`: anything after it is dead code (found 2026-11-21: the status rewrite was last, so it never ran)
	i, j := strings.Index(string(b), statusRolledBack), strings.LastIndex(string(b), "exit $RC")
	if err != nil || i < 0 || j < 0 || i > j {
		t.Errorf("the status rewrite must come before the script's final exit: i=%d exit=%d err=%v\n%s", i, j, err, b)
	}
}

func TestConfirm_RCLI54_SetsConfirmedAndStatusPrintsTheStates(t *testing.T) {
	e := newEnv(t)
	confirmable(e)
	_ = writeStatus(newCtx(e), &Status{State: StDone, Started: "2026-10-30T12:00:00Z", Log: "x"})
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "confirmed") {
		t.Errorf("status:\n%s", e.out)
	}
	_ = writeStatus(newCtx(e), &Status{State: StRolledBack, Started: "s", Log: "x"})
	if e.ctl("status"); !strings.Contains(e.out.String(), "was rolled back") {
		t.Errorf("status:\n%s", e.out)
	}
}
