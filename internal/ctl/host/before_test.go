// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

const (
	rulesetDocker = "table ip nat {\n\tchain PREROUTING {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t}\n}\n"
	rulesetHold   = "table inet dmz {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n"
)

func readFile(t *testing.T, root, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// R-CLI-52 F2 (owner, 2026-11-21): before anything changes the takeover records the live ruleset, nftables.conf (or that it did not exist), the unit states
// of the firewall loaders and ssh, and the drop-ins of nftables.service.
func TestSaveBefore_RCLI52_RecordsTheFirewallAndSSHUnits(t *testing.T) {
	e := newEnv(t)
	_ = os.MkdirAll(filepath.Join(e.root, "etc/systemd/system/nftables.service.d"), 0o755)
	_ = os.WriteFile(filepath.Join(e.root, "etc/systemd/system/nftables.service.d/mine.conf"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(e.root, "etc/nftables.conf"), []byte("# mine\n"), 0o644)
	e.run.On(`^nft list ruleset`, apply.Result{Stdout: rulesetDocker})
	e.run.On(`^systemctl is-active sshd.service`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-enabled sshd.service`, apply.Result{Stdout: "enabled\n"})
	if err := saveBefore(newCtx(e)); err != nil {
		t.Fatal(err)
	}
	d := "var/lib/dmz/takeover-before/"
	if got := readFile(t, e.root, d+"nft-ruleset.txt"); got != rulesetDocker {
		t.Errorf("ruleset: %q", got)
	}
	if got := readFile(t, e.root, d+"nftables.conf"); got != "# mine\n" {
		t.Errorf("nftables.conf: %q", got)
	}
	if u := readFile(t, e.root, d+"units.txt"); !strings.Contains(u, "sshd.service active enabled") || !strings.Contains(u, "nftables.service - -") {
		t.Errorf("units:\n%s", u)
	}
	if got := readFile(t, e.root, d+"nftables-dropins.txt"); !strings.Contains(got, "/etc/systemd/system/nftables.service.d/mine.conf") {
		t.Errorf("drop-ins: %q", got)
	}
	// no nftables.conf: a marker
	_ = os.Remove(filepath.Join(e.root, "etc/nftables.conf"))
	if err := saveBefore(newCtx(e)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.root, d+"nftables.conf.absent")); err != nil {
		t.Errorf("the marker that nftables.conf did not exist: %v", err)
	}
}

func TestDropTables_RCLI52(t *testing.T) {
	got := dropTables(rulesetDocker + rulesetHold)
	if len(got) != 1 || !got["inet dmz"] {
		t.Errorf("only a table with an input hook and policy drop counts: %v", got)
	}
}

// the takeover itself records the firewall before it arms anything.
func TestTakeover_RCLI52_RecordsTheFirewallBeforeChangingAnything(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatal(e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^nft list ruleset`, apply.Result{Stdout: rulesetDocker})
	e.run.Log = nil
	e.ctl("takeover")
	if got := readFile(t, e.root, "var/lib/dmz/takeover-before/nft-ruleset.txt"); got != rulesetDocker {
		t.Errorf("ruleset: %q", got)
	}
	if s := readFile(t, e.root, "usr/lib/dmz/takeover-rollback.sh"); !strings.Contains(s, "takeover-before") || strings.Index(s, "takeover-before") > strings.Index(s, "exit $RC") {
		t.Errorf("the script restores the firewall before its exit:\n%s", s)
	}
}

// sshBefore records sshd active and the live ruleset of a box without a drop table.
func sshBefore(t *testing.T, e *env) {
	t.Helper()
	e.run.On(`^systemctl is-active sshd.service`, apply.Result{Stdout: "active\n"})
	e.run.On(`^nft list ruleset`, apply.Result{Stdout: rulesetDocker})
	if err := saveBefore(newCtx(e)); err != nil {
		t.Fatal(err)
	}
}

// R-CLI-53 (owner, 2026-11-21): a rollback leaves ssh as it was, and proves it: sshd active, port 22 listening, no drop-policy table that was not there before.
func TestRollbackNow_RCLI53_VerifiesSSHAfterwards(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	sshBefore(t, e)
	e.run.On(`^ss -H -ltn`, apply.Result{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"})
	if rc := e.ctl("rollback"); rc != 0 || !strings.Contains(e.err.String(), "ssh is as it was") {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if e.run.Index("ss -H -ltn") < 0 {
		t.Error("the listener on port 22 is checked")
	}
}

// R-CLI-53: a leftover table that drops input is deleted and a stopped sshd is started again, then verified.
func TestRollbackNow_RCLI53_RepairsALeftoverHoldTableAndASilentSshd(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	sshBefore(t, e)
	e.run.On(`^systemctl is-active sshd.service`, apply.Result{Stdout: "inactive\n", Code: 3}, apply.Result{Stdout: "active\n"})
	e.run.On(`^nft list ruleset`, apply.Result{Stdout: rulesetDocker + rulesetHold}, apply.Result{Stdout: rulesetDocker})
	e.run.On(`^ss -H -ltn`, apply.Result{Stdout: ""}, apply.Result{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"})
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	for _, want := range []string{"nft delete table inet dmz", "systemctl start sshd.service"} {
		if e.run.Index(want) < 0 {
			t.Errorf("repair %q not run:\n%s", want, strings.Join(e.run.Log, "\n"))
		}
	}
}

// R-CLI-53: ssh still broken after the repair: the loud block, non-zero, state failed.
func TestRollbackNow_RCLI53_SSHStillCutIsLoud(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	snapshotFile(t, e)
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	sshBefore(t, e)
	e.run.On(`^nft list ruleset`, apply.Result{Stdout: rulesetDocker + rulesetHold})
	e.run.On(`^systemctl is-active sshd.service`, apply.Result{Stdout: "active\n"}, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("rollback"); rc == 0 {
		t.Fatal("must fail")
	}
	for _, want := range []string{"THE NETWORK WAS NOT RESTORED", "table inet dmz", "sshd.service is not active"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("block lacks %q:\n%s", want, e.err)
		}
	}
}
