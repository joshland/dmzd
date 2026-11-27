// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// detachEnv is an adopted box whose takeover runs detached: the transient unit is faked (nothing starts it; a goroutine plays the unit by writing the
// status file and the log, as `--internal-run` does). Gap: real systemd-run behaviour is never exercised here.
func detachEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	delete(e.vars, InlineEnv)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	// the first look (is one already running?) says no, the later ones say the unit is up
	e.run.On(`^systemctl is-active dmz-takeover-run.service`, apply.Result{Stdout: "inactive\n", Code: 3}, apply.Result{Stdout: "active\n"})
	old := pollEvery
	pollEvery = time.Millisecond
	oldMax, oldTail := waitMax, tailWait
	waitMax, tailWait = 3*time.Second, 20*time.Millisecond
	t.Cleanup(func() { pollEvery, waitMax, tailWait = old, oldMax, oldTail })
	return e
}

// playUnit waits for the running status, then ends it with state and the text of the log.
func playUnit(e *env, state, logText string) {
	go func() {
		p := filepath.Join(e.root, StatusFile)
		for i := 0; i < 5000; i++ {
			if b, err := os.ReadFile(p); err == nil {
				var s Status
				if json.Unmarshal(b, &s) == nil && s.State == StRunning {
					_ = os.WriteFile(s.Log, []byte(logText), 0o644)
					s.State, s.Finished = state, "2026-10-30T12:00:05Z"
					nb, _ := json.Marshal(s)
					_ = os.WriteFile(p, nb, 0o644)
					return
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()
}

func TestTakeover_RCLI54_RunsAsATransientUnit(t *testing.T) {
	for _, tc := range []struct {
		name, state, log string
		wantRC           int
		outHas, errHas   string
	}{
		{"done: the same output as the in-process takeover", StDone, "The interfaces are managed by dmzd now.\n", 0, "managed by dmzd now", "WARNING: you are connected over ssh"},
		{"failed: the log is shown on stderr, rc 1", StFailed, "the takeover failed at \"x\"\n", 1, "", "the takeover failed"},
		{"rolled back: rc 1", StRolledBack, "rolled back; the timer is cancelled.\n", 1, "", "rolled back"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := detachEnv(t)
			playUnit(e, tc.state, tc.log)
			if rc := e.ctl("takeover", "--window", "5"); rc != tc.wantRC {
				t.Fatalf("rc %d, want %d\nout:%s\nerr:%s", rc, tc.wantRC, e.out, e.err)
			}
			run := strings.Join(e.run.Ran("systemd-run"), "\n")
			for _, w := range []string{"--unit=dmz-takeover-run", "--collect", "StandardOutput=append:" + filepath.Join(e.root, "var/log/dmz/takeover-"), "host takeover --internal-run --window 5"} {
				if !strings.Contains(run, w) {
					t.Errorf("systemd-run lacks %q:\n%s", w, run)
				}
			}
			// the foreground command did none of the work itself
			if strings.Contains(strings.Join(e.run.Log, "\n"), "systemctl enable --now systemd-networkd") {
				t.Error("the foreground command must leave the work to the unit")
			}
			if tc.outHas != "" && !strings.Contains(e.out.String(), tc.outHas) {
				t.Errorf("stdout lacks %q:\n%s", tc.outHas, e.out)
			}
			if !strings.Contains(e.err.String(), tc.errHas) && tc.name != "done: the same output as the in-process takeover" {
				t.Errorf("stderr lacks %q:\n%s", tc.errHas, e.err)
			}
		})
	}
}

// R-CLI-54: over ssh the takeover is not refused: it warns and goes on.
func TestTakeover_RCLI54_SSHWarnsAndProceeds(t *testing.T) {
	for _, tc := range []struct {
		name string
		ssh  string
		warn bool
	}{{"over ssh", "10.0.0.9 5555 203.0.113.2 22", true}, {"on the console", "", false}} {
		t.Run(tc.name, func(t *testing.T) {
			e := detachEnv(t)
			e.vars["SSH_CONNECTION"] = tc.ssh
			playUnit(e, StDone, "ok\n")
			if rc := e.ctl("takeover"); rc != 0 {
				t.Fatalf("rc %d: %s", rc, e.err)
			}
			w := strings.Contains(e.err.String(), "connection will be lost") && strings.Contains(e.err.String(), "dmzctl host confirm") && strings.Contains(e.err.String(), "dmzctl host status")
			if w != tc.warn {
				t.Errorf("warning shown %v, want %v:\n%s", w, tc.warn, e.err)
			}
			if len(e.run.Ran("systemd-run --unit=dmz-takeover-run")) != 1 {
				t.Error("the unit must start either way")
			}
		})
	}
}

func TestTakeover_RCLI54_StatusFileWhileRunningAndFailures(t *testing.T) {
	t.Run("the status is written before the unit starts, with addresses, deadline and log", func(t *testing.T) {
		e := detachEnv(t)
		var seen Status
		// the unit "ends" at once without a result: the foreground command notices
		e.run.On(`^systemctl is-active dmz-takeover-run.service`, apply.Result{Stdout: "inactive\n", Code: 3})
		if rc := e.ctl("takeover", "--window", "7"); rc != 1 {
			t.Fatalf("rc %d, want 1 (the unit ended without a result)", rc)
		}
		b, err := os.ReadFile(filepath.Join(e.root, StatusFile))
		if err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal(b, &seen)
		if seen.Started == "" || seen.ConfirmDeadline == "" || seen.Log == "" || len(seen.Addresses) == 0 {
			t.Errorf("status: %+v", seen)
		}
		if !strings.Contains(strings.Join(seen.Addresses, " "), "192.168.1.1/24") || !strings.Contains(strings.Join(seen.Addresses, " "), "203.0.113.2/29") {
			t.Errorf("addresses of the config: %v", seen.Addresses)
		}
	})
	t.Run("the unit cannot start: nothing changed, status failed", func(t *testing.T) {
		e := detachEnv(t)
		e.run.On(`^systemd-run --unit=dmz-takeover-run`, apply.Result{Code: 1, Stderr: "no"})
		if rc := e.ctl("takeover"); rc != 1 || !strings.Contains(e.err.String(), "cannot start the takeover unit") {
			t.Fatalf("rc %d: %s", rc, e.err)
		}
		s, err := readStatus(newCtx(e))
		if err != nil || s.State != StFailed {
			t.Errorf("status %+v %v", s, err)
		}
	})
}

// R-CLI-54: the in-process path (the unit's own code) writes done, rolled-back or failed.
func TestTakeover_RCLI54_InProcessStatusStates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e *env)
		want  string
	}{
		{"done", func(e *env) {}, StDone},
		{"a step fails and the rollback works", func(e *env) {
			e.run.On(`^systemctl enable --now systemd-networkd.service`, apply.Result{Code: 1})
		}, StRolledBack},
		{"the rollback fails too", func(e *env) {
			e.run.On(`^systemctl enable --now systemd-networkd.service`, apply.Result{Code: 1})
			e.run.On(`^sh /usr/lib/dmz/takeover-rollback.sh`, apply.Result{Code: 1})
			e.run.On(`^sh /usr/lib/dmz/takeover-live-restore.sh`, apply.Result{Code: 1})
		}, StFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatal(e.err)
			}
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
			tc.setup(e)
			e.ctl("takeover", "--window", "5", "--internal-run")
			s, err := readStatus(newCtx(e))
			if err != nil || s.State != tc.want || s.Finished == "" || s.Log == "" {
				t.Errorf("status %+v (%v), want state %s", s, err, tc.want)
			}
		})
	}
}

func TestHostStatus_RCLI54_PrintsTheFile(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "no takeover has run") {
		t.Fatalf("no file: rc %d %s", rc, e.out)
	}
	_ = writeStatus(newCtx(e), &Status{State: StDone, Started: "2026-10-30T12:00:00Z", Finished: "2026-10-30T12:00:05Z", Addresses: []string{"192.168.1.1/24"},
		ConfirmDeadline: "2026-10-30T12:10:00Z", Log: "/var/log/dmz/takeover-x.log"})
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	for _, w := range []string{"done", "192.168.1.1/24", "2026-10-30T12:10:00Z", "/var/log/dmz/takeover-x.log", "dmzctl host confirm"} {
		if !strings.Contains(e.out.String(), w) {
			t.Errorf("status lacks %q:\n%s", w, e.out)
		}
	}
}

func TestTakeover_RCLI54_InternalFlagIsHidden(t *testing.T) {
	e := newEnv(t)
	e.ctl("takeover", "--help")
	if strings.Contains(e.out.String()+e.err.String(), "internal-run") {
		t.Errorf("--internal-run must not show in the help:\n%s%s", e.out, e.err)
	}
}

// R-CLI-71: the status turns confirmed while the unit still prints the end of the auto-confirm and starts provisioning (local KVM test 2026-11-22: the
// console lacked "Verified and confirmed" and the webbs URL). The foreground waits for the unit to end, then prints the whole log.
func TestTakeover_RCLI71_ForegroundPrintsTheLogAfterTheUnitEnds(t *testing.T) {
	e := detachEnv(t)
	tailWait = 3 * time.Second
	var ended atomic.Bool
	looked := false // the first look (is one already running?) says no
	e.run.OnFunc(`^systemctl is-active dmz-takeover-run.service`, func() apply.Result {
		if !looked || ended.Load() {
			looked = true
			return apply.Result{Stdout: "inactive\n", Code: 3}
		}
		return apply.Result{Stdout: "active\n"}
	})
	playUnit(e, StConfirmed, "Masked the suppressed services\n")
	go func() {
		p := filepath.Join(e.root, StatusFile)
		for i := 0; i < 5000; i++ {
			if b, err := os.ReadFile(p); err == nil {
				var s Status
				if json.Unmarshal(b, &s) == nil && s.State == StConfirmed {
					time.Sleep(50 * time.Millisecond)
					f, _ := os.OpenFile(s.Log, os.O_APPEND|os.O_WRONLY, 0o644)
					fmt.Fprint(f, "Verified and confirmed\nprovisioning mode is on\n")
					f.Close()
					ended.Store(true)
					return
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\nerr:%s", rc, e.err)
	}
	for _, w := range []string{"Masked the suppressed services", "Verified and confirmed", "provisioning mode is on"} {
		if !strings.Contains(e.out.String(), w) {
			t.Errorf("stdout lacks %q:\n%s", w, e.out)
		}
	}
}

// R-CLI-54: one odd answer from systemctl while the run reloads systemd (a timeout prints nothing; "activating", "reloading") is not the unit's end:
// the foreground keeps waiting and reports the run's real result (local KVM bed V2, 2026-11-27: the takeover was marked failed, then confirmed).
func TestTakeover_RCLI54_TransientUnitStateIsNotAnEnd(t *testing.T) {
	cases := []struct {
		name    string
		answers []string // what is-active says on the polls after the first look, then "active" until the unit is played out
		wantRC  int
	}{
		{"an empty answer once", []string{""}, 0},
		{"activating then reloading", []string{"activating", "reloading"}, 0},
		{"inactive on one poll only", []string{"inactive", "active"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := detachEnv(t)
			var n atomic.Int32
			var ended atomic.Bool
			e.run.OnFunc(`^systemctl is-active dmz-takeover-run.service`, func() apply.Result {
				i := int(n.Add(1)) - 2 // call 1 is the "already running?" look
				switch {
				case i < 0 || ended.Load():
					return apply.Result{Stdout: "inactive\n", Code: 3}
				case i < len(tc.answers):
					return apply.Result{Stdout: tc.answers[i] + "\n", Code: map[bool]int{true: 0, false: 3}[tc.answers[i] == "active"]}
				}
				if i == len(tc.answers)+3 {
					playUnit(e, StConfirmed, "Verified and confirmed\n")
				}
				return apply.Result{Stdout: "active\n"}
			})
			go func() {
				p := filepath.Join(e.root, StatusFile)
				for k := 0; k < 5000; k++ {
					if s, err := readStatusFile(p); err == nil && s.State == StConfirmed {
						ended.Store(true)
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
			if rc := e.ctl("takeover", "--window", "5"); rc != tc.wantRC {
				t.Fatalf("rc %d, want %d\nerr: %s", rc, tc.wantRC, e.err)
			}
			if s, err := readStatus(newCtx(e)); err != nil || s.State != StConfirmed {
				t.Errorf("status %+v %v, want confirmed", s, err)
			}
		})
	}
}

func readStatusFile(p string) (Status, error) {
	var s Status
	b, err := os.ReadFile(p)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}
