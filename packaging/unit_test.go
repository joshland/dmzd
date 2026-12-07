// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"strings"
	"testing"
)

// R-ALERT-11, R-SEC (security.md): dmzd.service keeps its address-family restriction but allows AF_PACKET, which `arping -D` needs for the duplicate-address
// probe of AL-NET-9 (the bed's V19 found the engine silent where the doctor, run from a shell, saw the duplicate).
func TestUnit_RALERT11_DmzdMayProbeARP(t *testing.T) {
	b, err := os.ReadFile("arch/dmzd.service")
	if err != nil {
		t.Fatal(err)
	}
	var fams []string
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "RestrictAddressFamilies="); ok {
			fams = strings.Fields(v)
		}
	}
	want := map[string]bool{"AF_UNIX": true, "AF_INET": true, "AF_INET6": true, "AF_NETLINK": true, "AF_PACKET": true}
	if len(fams) != len(want) {
		t.Fatalf("RestrictAddressFamilies=%v, want exactly %v", fams, want)
	}
	for _, f := range fams {
		if !want[f] {
			t.Errorf("unexpected family %s", f)
		}
	}
}

// R-CFG-58 (bed V1 found it): dmzd.service must start on a box with the two files (dmzd.yml) as well as on a legacy one-file gateway.yml. The "|" prefix makes the
// path conditions an OR; a plain ConditionPathExists on gateway.yml alone kept the daemon down after a takeover that writes node.yml and dmzd.yml.
func TestUnit_RCFG58_DmzdStartsWithTheTwoFilesOrTheOldOne(t *testing.T) {
	b, err := os.ReadFile("arch/dmzd.service")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "ConditionPathExists="); ok {
			if !strings.HasPrefix(v, "|") {
				t.Errorf("%q: a path condition of dmzd.service is an OR (a | prefix), else one layout can never start it", ln)
			}
			have[strings.TrimPrefix(v, "|")] = true
		}
	}
	for _, p := range []string{"/etc/dmz/dmzd.yml", "/etc/dmz/gateway.yml"} {
		if !have[p] {
			t.Errorf("dmzd.service has no condition for %s: %v", p, have)
		}
	}
}

// R-SEC-25, report-108: dmzd.service must not forbid writable and executable memory. dmzd runs dnsdist (the apply's `dnsdist --check-config`, the
// console client of dmzReload), dnsdist's LuaJIT needs such memory, and under MemoryDenyWriteExecute=yes it aborts ("lua_atpanic triggered"): field
// unit on 2.1.46, every apply that changed dnsdist.conf failed to validate it.
func TestUnit_RSEC25_DmzdAllowsLuaJIT(t *testing.T) {
	b, err := os.ReadFile("arch/dmzd.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "MemoryDenyWriteExecute=") {
			t.Errorf("dmzd.service sets %q: dnsdist's LuaJIT, run by dmzd, cannot start under it (report-108)", ln)
		}
	}
}

// R-SEC-25, report-110: the upgrade restarts dmzd on the new unit, not the old one. pacman reloads systemd only at the end of the transaction, after
// post_upgrade, so the scriptlet reloads before its try-restart; report-108's unit change otherwise did not reach a running box. The rpm %post already does.
func TestPackage_RSEC25_UpgradeReloadsBeforeRestart(t *testing.T) {
	for _, tc := range []struct{ file, start string }{{"arch/dmzd.install", "post_upgrade()"}, {"rpm/dmzd.spec", "%post\n"}} {
		b, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i := strings.Index(s, tc.start)
		if i < 0 {
			t.Fatalf("%s: no %q", tc.file, tc.start)
		}
		s = s[i:]
		reload, restart := strings.Index(s, "systemctl daemon-reload"), strings.Index(s, "systemctl try-restart dmzd.service")
		if restart < 0 || reload < 0 || reload > restart {
			t.Errorf("%s: %s must run systemctl daemon-reload before systemctl try-restart dmzd.service (reload at %d, restart at %d)", tc.file, tc.start, reload, restart)
		}
	}
}
