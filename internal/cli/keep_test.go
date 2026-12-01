// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"io"
	"strings"
	"testing"
	"time"
)

// R-CLI-91: an apply through the daemon at a terminal ends in "Keep this change?": y confirms, n rolls back at once (exit 1: the change did not stay), no
// answer before the deadline fails and leaves the rollback to the daemon's timer. Without a terminal, or with --confirm-now, nothing is asked.
func TestKeep_RCLI91_AsksAfterTheApply(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	old, oldTTY := daemonConfig, StdinIsTerminal
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig, StdinIsTerminal = old, oldTTY })
	tests := []struct {
		name        string
		tty         bool
		answer      string
		confirmNow  bool
		blocked     bool // stdin never answers, and the deadline has passed
		wantCode    int
		wantConfirm int
		wantRoll    int
		wantErr     string
	}{
		{name: "yes keeps", tty: true, answer: "y\n", wantConfirm: 1, wantErr: "Keep this change?"},
		{name: "n rolls back now", tty: true, answer: "n\n", wantCode: 1, wantRoll: 1, wantErr: "Keep this change?"},
		{name: "enter alone is no", tty: true, answer: "\n", wantCode: 1, wantRoll: 1},
		{name: "no terminal asks nothing", tty: false, wantErr: ""},
		{name: "confirm now asks nothing", tty: true, confirmNow: true, wantConfirm: 1},
		{name: "no answer by the deadline", tty: true, blocked: true, wantCode: 1, wantErr: "no answer before"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := startFakeDaemon(t)
			StdinIsTerminal = func(*Ctx) bool { return tc.tty }
			cx, _, errb, _ := testCtx()
			cx.Socket, cx.Stdin = d.sock, strings.NewReader(tc.answer)
			if tc.blocked {
				pr, pw := io.Pipe()
				t.Cleanup(func() { pw.Close() })
				cx.Stdin = pr
				cx.Now = func() time.Time { return time.Date(2026, 10, 27, 12, 6, 0, 0, time.UTC) }
			}
			code := ApplyConfig(cx, cfg, ApplyOpts{Daemon: true, Keep: true, ConfirmNow: tc.confirmNow})
			if code != tc.wantCode || len(d.confirm) != tc.wantConfirm || d.rollbacks != tc.wantRoll || !strings.Contains(errb.String(), tc.wantErr) {
				t.Errorf("exit %d (want %d), confirms %v (want %d), rollbacks %d (want %d)\n%s", code, tc.wantCode, d.confirm, tc.wantConfirm, d.rollbacks, tc.wantRoll, errb)
			}
		})
	}
}

// R-CLI-92: undo with an apply waiting rolls it back now (exit 0); with nothing waiting it reports that it did not and the caller goes on.
func TestUndo_RCLI92_RollsBackThePendingApply(t *testing.T) {
	d := startFakeDaemon(t)
	cx, out, _, _ := testCtx()
	cx.Socket = d.sock
	if rc, pending := RollbackPending(cx); pending || rc != 0 || d.rollbacks != 0 {
		t.Fatalf("nothing waits: rc %d pending %v rollbacks %d", rc, pending, d.rollbacks)
	}
	d.pending = true
	if rc, pending := RollbackPending(cx); !pending || rc != 0 || d.rollbacks != 1 || !strings.Contains(out.String(), "rolled back") {
		t.Errorf("a change waits: rc %d pending %v rollbacks %d\n%s", rc, pending, d.rollbacks, out)
	}
	cx.Socket = ""
	if _, pending := RollbackPending(cx); pending {
		t.Error("no daemon: nothing to roll back through it")
	}
}

// R-CLI-93: an edit command copied under `change` (UnderChange) asks "Keep this change?" after its apply through the daemon; the original keeps asking
// nothing; the subcommands not listed are left out of the copy.
func TestUnderChange_RCLI93_EditsAskToKeep(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	old, oldTTY := daemonConfig, StdinIsTerminal
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig, StdinIsTerminal = old, oldTTY })
	StdinIsTerminal = func(*Ctx) bool { return true }
	edit := &Spec{Name: "obj", Subs: []*Spec{
		{Name: "list", Run: func(*Ctx, *Args) int { return 0 }},
		{Name: "set", Flags: EditFlags(), Run: func(c *Ctx, a *Args) int {
			return Edit(c, a, func(m *config.Map) (string, error) { m.Set("hostname", "fw-b"); return "hostname set", nil })
		}},
	}}
	moved := UnderChange(edit, "thing", "set")
	if len(moved.Subs) != 1 || moved.Subs[0].Name != "set" || moved.Name != "thing" || len(edit.Subs) != 2 {
		t.Fatalf("shape: %+v", moved.Subs)
	}
	root := &Spec{Name: "dmzctl", Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String}}, Subs: []*Spec{edit, moved}}
	for _, tc := range []struct {
		argv        []string
		answer      string
		wantConfirm int
		wantRoll    int
		asked       bool
	}{
		{[]string{"obj", "set"}, "", 0, 0, false},
		{[]string{"thing", "set"}, "y\n", 1, 0, true},
		{[]string{"thing", "set"}, "n\n", 0, 1, true},
	} {
		d := startFakeDaemon(t)
		cx, _, errb, _ := testCtx()
		cx.Socket, cx.Stdin = d.sock, strings.NewReader(tc.answer)
		code := Execute(cx, root, append([]string{"-c", cfg}, tc.argv...))
		if (code == 0) != (tc.wantRoll == 0) || len(d.confirm) != tc.wantConfirm || d.rollbacks != tc.wantRoll || strings.Contains(errb.String(), "Keep this change?") != tc.asked {
			t.Errorf("%v answer %q: exit %d, confirms %v, rollbacks %d\n%s", tc.argv, tc.answer, code, d.confirm, d.rollbacks, errb)
		}
	}
}
