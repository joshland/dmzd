// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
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
