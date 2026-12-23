// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var haExamples = []string{"gateway-ha-vpn", "gateway-ha-6in4", "gateway-bird-ha", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"}

// TestHA_RHA35_DropinRunsTheRoleStep: in every pair shape (VIP, guarded VIP, shared WAN) conntrackd's drop-in runs the role step after each start, never
// failing the start ("-") and outside any sandbox ("+"); the script is rendered executable. report-81: the drop-in had no start-time step.
func TestHA_RHA35_DropinRunsTheRoleStep(t *testing.T) {
	for _, ex := range haExamples {
		p := renderExample(t, ex)
		if d := mustFile(t, p, ctDropin); !strings.Contains(d, "\nExecStartPost=-+/usr/lib/dmz/ha/conntrackd-role.sh\n") {
			t.Errorf("%s: the conntrackd drop-in has no role step:\n%s", ex, d)
		}
		f := p.File(ctRole)
		if f == nil {
			t.Errorf("%s: %s is not rendered", ex, ctRole)
			continue
		}
		if f.Mode != 0o755 {
			t.Errorf("%s: %s mode %o, want 0755", ex, ctRole, f.Mode)
		}
	}
	if renderExample(t, "gateway-standalone").File(ctRole) != nil {
		t.Error("a standalone node renders the conntrackd role step")
	}
	// the overlay shape keeps the step next to its own lines
	m := renderExampleModel(t, "gateway-ha-shared-wan")
	if !strings.Contains(conntrackdDropinText(m), "ExecStartPost=-+"+ctRole+"\n") {
		t.Error("no role step in the drop-in")
	}
}

// roleRun runs the rendered role step under sh with a fake conntrackd that records its arguments and a fake logger. sockAfter is the number of `-s`
// calls that fail before the control socket answers (-1: never).
func roleRun(t *testing.T, state string, sockAfter int, args ...string) (calls, logged, stdout string) {
	t.Helper()
	dir := t.TempDir()
	if state != "" {
		if err := os.WriteFile(filepath.Join(dir, "ha.state"), []byte(state+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ct := `#!/bin/sh
shift 2
printf "%s\n" "$1" >> ` + dir + `/calls
if [ "$1" = -s ]; then
    n=$(cat ` + dir + `/s 2>/dev/null || echo 0); echo $((n + 1)) > ` + dir + `/s
    [ ` + strconv.Itoa(sockAfter) + ` -ge 0 ] && [ "$n" -ge ` + strconv.Itoa(sockAfter) + ` ] && exit 0
    exit 1
fi
exit 0
`
	lg := "#!/bin/sh\nshift 2\necho \"$1\" >> " + dir + "/log\n"
	for name, body := range map[string]string{"conntrackd": ct, "logger": lg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.NewReplacer("/usr/bin/conntrackd", dir+"/conntrackd", "/run/dmz/ha.state", dir+"/ha.state", "logger ", dir+"/logger ", "sleep 0.5", "true").Replace(ctRoleScript(&model.Model{}))
	sh := filepath.Join(dir, "role.sh")
	if err := os.WriteFile(sh, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", append([]string{sh}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("role step failed (it must never fail): %v\n%s", err, out)
	}
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	l, _ := os.ReadFile(filepath.Join(dir, "log"))
	return strings.Join(strings.Fields(string(c)), " "), string(l), string(out)
}

// TestHA_RHA35_RoleStepFollowsTheState runs the rendered step: on BACKUP it asks the peer for a resync (-n), on MASTER it resyncs with the kernel and sends
// a bulk update (-R, -B), both only after the control socket answered; on FAULT, STOP or no state it does nothing; a socket that never answers ends the
// step after the bounded wait, exit 0, without a resync; every step is logged under dmz-ha, and printed with --print. report-81: a conntrackd restarted on
// the standby never asked for a resync, so the peer's idle flows were missing at the next failover.
func TestHA_RHA35_RoleStepFollowsTheState(t *testing.T) {
	tests := []struct {
		state     string
		sockAfter int
		calls     string
		log       string
	}{
		{"BACKUP", 0, "-s -n", "BACKUP, conntrackd -n (request resync)"},
		{"BACKUP", 3, "-s -s -s -s -n", "BACKUP, conntrackd -n (request resync)"}, // a slow start: the step waits for the socket
		{"MASTER", 0, "-s -R -B", "MASTER, conntrackd -B (bulk update to peer)"},
		{"FAULT", 0, "", "VRRP state FAULT, nothing to do"},
		{"STOP", 0, "", "VRRP state STOP, nothing to do"},
		{"", 0, "", "VRRP state unknown, nothing to do"},
		{"BACKUP", -1, strings.TrimSpace(strings.Repeat("-s ", ctRoleWait)), "did not answer within 10 s; no resync"},
	}
	for _, tc := range tests {
		calls, log, out := roleRun(t, tc.state, tc.sockAfter)
		if calls != tc.calls {
			t.Errorf("%q sock after %d: calls %q, want %q", tc.state, tc.sockAfter, calls, tc.calls)
		}
		if !strings.Contains(log, tc.log) {
			t.Errorf("%q: log %q, want %q", tc.state, log, tc.log)
		}
		if out != "" {
			t.Errorf("%q: the unit's step prints nothing without --print: %q", tc.state, out)
		}
	}
	if _, log, out := roleRun(t, "BACKUP", 0, "--print"); out != log || !strings.Contains(out, "conntrackd -n (request resync)") {
		t.Errorf("--print: out %q, log %q", out, log)
	}
}

// R-HA-35, report-178: conntrackd binds the HA link's address, which networkd may not have set yet when the boot starts it ("can't open channel
// socket: Cannot assign requested address", field 2026-12-22). Every HA drop-in orders it after networkd and restarts it until the address is
// there, the plain link as the overlay already did (report-14).
func TestHA_RHA35_Report178_ConntrackdRetriesUntilTheLinkAddress(t *testing.T) {
	for _, ex := range haExamples {
		d := mustFile(t, renderExample(t, ex), ctDropin)
		for _, want := range []string{"\nAfter=systemd-networkd.service", "\nStartLimitIntervalSec=0\n", "\nRestart=on-failure\n", "\nRestartSec=5\n"} {
			if !strings.Contains(d, want) {
				t.Errorf("%s: the conntrackd drop-in lacks %q:\n%s", ex, strings.TrimSpace(want), d)
			}
		}
	}
}
