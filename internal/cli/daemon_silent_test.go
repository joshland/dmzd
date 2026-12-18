// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-APPLY-49 (rig-fed run 1285): with the daemon's socket on the box an apply never falls back to the in-process engine, which has no rollback window.
// A socket that does not answer at once is tried again for a few seconds (a daemon that is starting); one that never answers is a refusal that says what
// to do. A box without the socket applies in-process as before.
func TestApply_RAPPLY49_ASilentSocketIsARefusalNotAnInProcessApply(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	old, oldWait := daemonConfig, daemonDialWait
	daemonConfig, daemonDialWait = cfg, 300*time.Millisecond
	t.Cleanup(func() { daemonConfig, daemonDialWait = old, oldWait })

	t.Run("a socket file nobody listens on is refused", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "dmzd.sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = l.Close() // the file stays, nothing answers
		cx, _, errb, r := testCtx()
		cx.Socket = sock
		code := Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply"})
		if code == 0 || len(r.Log) != 0 {
			t.Fatalf("exit %d, the in-process engine ran: %v", code, r.Log)
		}
		if e := errb.String(); !strings.Contains(e, sock) || !strings.Contains(e, "systemctl restart dmzd") || !strings.Contains(e, "no rollback") {
			t.Errorf("the refusal names the socket, the remedy and why: %q", e)
		}
	})
	t.Run("a daemon that answers after a moment is used", func(t *testing.T) {
		d := startFakeDaemon(t)
		cx, _, errb, r := testCtx()
		cx.Socket = d.sock
		if code := Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply"}); code != 0 || len(d.applies) != 1 || len(notPackageQueries(r.Log)) != 0 {
			t.Fatalf("exit %d %q, sends %d, in-process %v", code, errb, len(d.applies), notPackageQueries(r.Log))
		}
	})
	t.Run("no socket file: the in-process engine, as before", func(t *testing.T) {
		// as root (the CI container) the in-process apply is live and R-NET-15 waits up to 5 s for the WAN addresses: no real pause in a test
		oldSleep := apply.Sleep
		apply.Sleep = func(time.Duration) {}
		t.Cleanup(func() { apply.Sleep = oldSleep })
		// a long dial wait here: the apply itself may take longer than 300 ms on a loaded runner (run 1842), and only a wait for a daemon takes this long
		oldWait := daemonDialWait
		daemonDialWait = 30 * time.Second
		t.Cleanup(func() { daemonDialWait = oldWait })
		cx, _, errb, _ := testCtx()
		cx.Socket = filepath.Join(t.TempDir(), "absent.sock")
		if _, err := os.Stat(cx.Socket); err == nil {
			t.Fatal("the socket should not exist")
		}
		start := time.Now()
		Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply"})
		if strings.Contains(errb.String(), "nothing answers") || time.Since(start) >= daemonDialWait {
			t.Errorf("a box without the daemon is not refused and does not wait for one: %q", errb.String())
		}
	})
}
