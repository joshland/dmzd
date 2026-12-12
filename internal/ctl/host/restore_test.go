// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// liveAddrsGone is liveAddrs after a rollback that lost the static address of enp1s0.
func liveAddrsGone() string {
	return strings.Replace(liveAddrs, `{"family":"inet","local":"203.0.113.2","prefixlen":29,"scope":"global"},`, "", 1)
}

// snapshotFile writes what a takeover of the box of liveAddrs saved, for a `host rollback` run by another process.
func snapshotFile(t *testing.T, e *env) {
	t.Helper()
	if err := writeSnapshot(newCtx(e), takeSnapshot(liveAddrs, liveRoutes4)); err != nil {
		t.Fatal(err)
	}
}

func TestTakeSnapshot_RCLI52_StaticAddressesAndDefaultRoute(t *testing.T) {
	s := takeSnapshot(liveAddrs, liveRoutes4)
	if s.Default == nil || s.Default.Gateway != "203.0.113.1" || s.Default.Dev != "enp1s0" {
		t.Errorf("default route: %+v", s.Default)
	}
	got := map[string]bool{}
	for _, a := range s.Addrs {
		got[a.Dev+" "+a.Prefix] = true
	}
	for _, want := range []string{"enp1s0 203.0.113.2/29", "enp1s0 2001:db8::2/64"} {
		if !got[want] {
			t.Errorf("snapshot lacks %q: %+v", want, s.Addrs)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "enp3s0") || strings.HasPrefix(k, "docker0") || strings.Contains(k, "fe80") {
			t.Errorf("a DHCP, virtual or link-local address is not saved: %s", k)
		}
	}
	if d := takeSnapshot(liveAddrs, `[{"dst":"default","gateway":"10.0.0.1","dev":"enp3s0","protocol":"dhcp"}]`).Default; d != nil {
		t.Errorf("a DHCP default route is not checked: %+v", d)
	}
}

// R-CLI-53 (field incident 2026-11-21): the script runs to its end (sh, waited for) and only then is the timer stopped; `systemctl start` of the
// unit returns when the process starts and is no longer used.
func TestRollbackNow_RCLI53_RunsTheScriptSynchronouslyThenStopsTheTimer(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	sh, stop := e.run.Index("sh /usr/lib/dmz/takeover-rollback.sh"), e.run.Index("systemctl stop dmz-takeover-rollback.timer")
	if sh < 0 || stop < 0 || sh > stop {
		t.Errorf("the script runs first, then the timer stops:\n%s", strings.Join(e.run.Log, "\n"))
	}
	if e.run.Index("systemctl start dmz-takeover-rollback") >= 0 {
		t.Error("the unit is not started any more (it returns before the script ends)")
	}
	if !strings.Contains(e.err.String(), "verified") || !strings.Contains(e.out.String(), "rolled back") {
		t.Errorf("says it verified:\nout:%s\nerr:%s", e.out, e.err)
	}
}

// R-CLI-53, R-CLI-52 F2: a verification that finds the address missing runs the live restore once more; if that works the rollback succeeded.
func TestRollbackNow_RCLI53_RetryRestoresTheMissingAddress(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrsGone()}, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if e.run.Index("sh /usr/lib/dmz/takeover-live-restore.sh") < 0 {
		t.Errorf("the live restore is run once more:\n%s", strings.Join(e.run.Log, "\n"))
	}
	if strings.Contains(e.err.String(), "NOT RESTORED") {
		t.Errorf("the retry worked:\n%s", e.err)
	}
}

// R-CLI-53, R-CLI-52 F2: still wrong after the retry: the loud block, the manual commands, a non-zero exit and the state failed.
func TestRollbackNow_RCLI53_StillMissingIsLoudAndFails(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	_ = os.MkdirAll(filepath.Join(e.root, "var/lib/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(e.root, "var/lib/dmz/takeover-status.json"), []byte(`{"state":"running","started":"x","addresses":[],"log":""}`), 0o644)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrsGone()})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: "[]"})
	if rc := e.ctl("rollback"); rc == 0 {
		t.Fatal("must fail")
	}
	for _, want := range []string{"THE NETWORK WAS NOT RESTORED", "203.0.113.2/29", "sh /usr/lib/dmz/takeover-rollback.sh",
		"ip addr add 203.0.113.2/29 dev enp1s0", "ip route replace default via 203.0.113.1 dev enp1s0"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("block lacks %q:\n%s", want, e.err)
		}
	}
	if n := len(e.run.Ran("takeover-live-restore.sh")); n != 1 {
		t.Errorf("the retry runs once, ran %d times", n)
	}
	b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/takeover-status.json"))
	var st Status
	if json.Unmarshal(b, &st) != nil || st.State != StFailed {
		t.Errorf("the status file says %q, want failed:\n%s", st.State, b)
	}
}

// R-CLI-52 F2: the failed-step path of the takeover is the same synchronous, verified rollback, using the snapshot taken in the process.
func TestTakeover_RCLI52_F2RollbackIsSynchronousAndVerified(t *testing.T) {
	prepare := func(e *env) {
		if rc := e.ctl("adopt", "--write"); rc != 0 {
			t.Fatalf("adopt: %s", e.err)
		}
		e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
		e.run.On(`^ip -j route show$`, apply.Result{Stdout: liveRoutes4})
		e.run.On(`^ip -6 -j route show$`, apply.Result{Stdout: liveRoutes6})
		e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
		e.run.On(`^systemctl disable --now NetworkManager`, apply.Result{Code: 1, Stderr: "boom"})
	}
	// the verified way back
	e := newEnv(t)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	prepare(e)
	adoptReads := len(e.run.Ran("ip -j addr show"))
	e.run.Log = nil
	if rc := e.ctl("takeover"); rc == 0 {
		t.Fatal("the failed step fails the takeover")
	}
	sh, stop := e.run.Index("sh /usr/lib/dmz/takeover-rollback.sh"), e.run.Index("systemctl stop dmz-takeover-rollback.timer")
	if sh < 0 || stop < sh || e.run.Index("systemctl start dmz-takeover-rollback") >= 0 {
		t.Errorf("F2 runs the script and waits, then stops the timer:\n%s", strings.Join(e.run.Log, "\n"))
	}
	if !strings.Contains(e.err.String(), "verified") || !strings.Contains(e.err.String(), "rolled back") {
		t.Errorf("success line:\n%s", e.err)
	}
	total := adoptReads + len(e.run.Ran("ip -j addr show"))
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/dmz/takeover-snapshot.json")); err != nil {
		t.Errorf("the snapshot copy for `host rollback` is written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "usr/lib/dmz/takeover-live-restore.sh")); err != nil {
		t.Errorf("the live-restore part is written alone too: %v", err)
	}
	// the same run, the last address reads (the verification and its retry) find the address gone
	e2 := newEnv(t)
	var answers []apply.Result
	for i := 0; i < total-1; i++ {
		answers = append(answers, apply.Result{Stdout: liveAddrs})
	}
	answers = append(answers, apply.Result{Stdout: liveAddrsGone()})
	e2.run.On(`^ip -j addr show`, answers...)
	prepare(e2)
	if rc := e2.ctl("takeover"); rc == 0 {
		t.Fatal("fails")
	}
	if !strings.Contains(e2.err.String(), "THE NETWORK WAS NOT RESTORED") || e2.run.Index("takeover-live-restore.sh") < 0 {
		t.Errorf("retry, then the loud block:\n%s", e2.err)
	}
	b, _ := os.ReadFile(filepath.Join(e2.root, "var/lib/dmz/takeover-status.json"))
	if !strings.Contains(string(b), `"failed"`) {
		t.Errorf("state failed:\n%s", b)
	}
}

// report-106, R-CLI-52 F2, R-CLI-64: `ip -j route` prints no "protocol" for a route of protocol boot (one added by `ip route add` with no proto, as rig
// 1b's default route was). The rollback saves it, restores it and checks it like a static one; before, it was skipped and "verified" was printed anyway.
func TestRollback_RCLI52_ABootRouteWithoutProtocolIsSavedRestoredAndChecked(t *testing.T) {
	boot := `[{"dst":"default","gateway":"203.0.113.1","dev":"enp1s0","flags":[]}]`
	s := takeSnapshot(liveAddrs, boot)
	if s.Default == nil || s.Default.Gateway != "203.0.113.1" || s.Default.Dev != "enp1s0" {
		t.Errorf("the boot default route is saved: %+v", s.Default)
	}
	if lr := liveRestore(liveAddrs, boot, "[]"); !strings.Contains(lr, "ip route replace default via 203.0.113.1 dev enp1s0") {
		t.Errorf("the live restore puts it back:\n%s", lr)
	}

	e := newEnv(t)
	timerActive(e)
	if err := writeSnapshot(newCtx(e), s); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: "[]"})
	if rc := e.ctl("rollback"); rc == 0 {
		t.Fatalf("a boot default route still missing after the retry fails the rollback\n%s", e.err)
	}
	if !strings.Contains(e.err.String(), "default route via 203.0.113.1 dev enp1s0") || strings.Contains(e.err.String(), "verified:") {
		t.Errorf("names the missing route and does not say verified:\n%s", e.err)
	}
}

// report-106: with no static default route recorded, "verified" does not claim one.
func TestRollback_RCLI52_VerifiedClaimsNoRouteItDidNotCheck(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	if err := writeSnapshot(newCtx(e), takeSnapshot(liveAddrs, "[]")); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: "[]"})
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	if strings.Contains(e.err.String(), "verified: the default route") || !strings.Contains(e.err.String(), "no static default route was recorded") {
		t.Errorf("says what it checked:\n%s", e.err)
	}
}

// report-86, R-CLI-52 F2: a NIC whose IPv4 address came from DHCP before the takeover is in the snapshot, and the verified rollback requires it to have an IPv4
// address again: it waits for the DHCP client (a later check that finds the lease passes), and a NIC still without one is the loud block and a failure, never
// "verified" (the Fedora rehearsal: a DHCP WAN file named 10-dmz-wan.network was deleted by the rollback and the box was "verified" with no address).
func TestRollbackNow_RCLI52_Report86_DHCPLinkMustComeBack(t *testing.T) {
	if s := takeSnapshot(liveAddrs, liveRoutes4); len(s.Dynamic) != 1 || s.Dynamic[0] != "enp3s0" {
		t.Fatalf("the DHCP NIC is recorded: %+v", s.Dynamic)
	}
	noLease := strings.Replace(liveAddrs, `{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","dynamic":true}`, "", 1)
	if noLease == liveAddrs {
		t.Fatal("the fixture changed: no DHCP address to remove")
	}
	defer func(p time.Duration) { dhcpPoll = p }(dhcpPoll)
	dhcpPoll = 0
	for _, tc := range []struct {
		name   string
		after  []apply.Result
		ok     bool
		errHas string
	}{
		{"the lease comes back while it waits", []apply.Result{{Stdout: noLease}, {Stdout: noLease}, {Stdout: liveAddrs}}, true, "1 DHCP link(s) (enp3s0) have an IPv4 address again"},
		{"the lease never comes back", []apply.Result{{Stdout: noLease}}, false, "an IPv4 address on enp3s0 (it had one from DHCP before the takeover)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			timerActive(e)
			snapshotFile(t, e)
			e.run.On(`^ip -j addr show`, tc.after...)
			e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
			rc := e.ctl("rollback")
			if (rc == 0) != tc.ok {
				t.Fatalf("rc %d, want ok=%v\n%s", rc, tc.ok, e.err)
			}
			if !strings.Contains(e.err.String(), tc.errHas) {
				t.Errorf("stderr lacks %q:\n%s", tc.errHas, e.err)
			}
			if !tc.ok && strings.Contains(e.err.String(), "verified:") {
				t.Errorf("a box without its DHCP address is never verified:\n%s", e.err)
			}
		})
	}
}
