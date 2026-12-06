// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// R-HA-25 rule 8, report-102 (rig run 1274, G on rig-sa): only a pivot starts the minimum interval. A BACKUP, FAULT or STOP call that finds the WAN already
// down changes nothing the ISP can see, so it does not stamp the pivot time. On sa-b the FAULT and BACKUP calls of a hard failover each stamped it and the
// MASTER pivot that followed waited 3.35 s (the standby-pivot skip of run 574 needs the pivot record, which a reboot or a cleanup of /run/dmz removes).
func TestPivot_RHA25_Rule8_ANoOpCallIsNotAPivot(t *testing.T) {
	for _, ex := range []string{"gateway-ha-shared-wan", "gateway-ha-shared-wan-secondary", "gateway-ha-shared-wan-lab"} {
		script, ok := fileText(renderExample(t, ex), "/usr/lib/dmz/ha/wan.sh")
		if !ok {
			t.Fatalf("%s: no wan.sh", ex)
		}
		down := regexp.MustCompile(`(?s)\ndown\(\) \{.*?\n\}\n`).FindString(script)
		tail := regexp.MustCompile(`(?s)\ncase "\$STATE" in\nMASTER\) up.*\z`).FindString(script)
		if down == "" || tail == "" {
			t.Fatalf("%s: wan.sh has no down() or no dispatch:\n%s", ex, script)
		}
		for _, c := range []struct {
			name, state string
			wanUp       bool
			stamps      bool
		}{
			{"BACKUP with the WAN up is a pivot", "BACKUP", true, true},
			{"BACKUP with the WAN already down is not", "BACKUP", false, false},
			{"FAULT with the WAN already down is not", "FAULT", false, false},
			{"STOP with the WAN already down is not", "STOP", false, false},
			{"MASTER is always a pivot", "MASTER", false, true},
		} {
			t.Run(ex+"/"+c.name, func(t *testing.T) {
				dir := t.TempDir()
				link := "return 1"
				if c.wanUp {
					link = "return 0"
				}
				// stubs: `ip link show` answers as the case says, everything else the functions call does nothing
				stubs := "ip() { [ \"$1\" = link ] && [ \"$2\" = show ] && { " + link + "; }; return 0; }\nnow() { echo 1000; }\nlog() { :; }\nstop_burst() { :; }\nup() { :; }\n" +
					"DHCPCD=true\nWAN=wan0\nACK=" + dir + "/ack\nPIVOT=" + dir + "/ha.pivot\nLAST=" + dir + "/wan.pivot.at\nSTATE=" + c.state + "\n"
				body := stubs + strings.NewReplacer("/usr/lib/dmz/time/role.sh", "true").Replace(down) + tail
				cmd := exec.Command("sh", "-c", body)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v: %s\n%s", err, b, body)
				}
				_, err := os.Stat(filepath.Join(dir, "wan.pivot.at"))
				if stamped := err == nil; stamped != c.stamps {
					t.Errorf("pivot time stamped=%v, want %v", stamped, c.stamps)
				}
			})
		}
	}
}
