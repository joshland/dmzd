// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/halog"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// the scripts keepalived runs on a transition (R-HA-1, R-HA-11, 11.6): none may wait on the journal
var kaRunScripts = []string{kaNotify, kaIPv6, kaWanSh, kaHaDir + "/wan-check.sh", kaHaDir + "/bird-gate.sh"}

// R-HA-56, R-HA-7 (Q-HA-53). TestHA_RHA56_KeepalivedAndItsScriptsLogOffTheJournal: on every HA example, keepalived runs with the console log
// only (-G -l, no -D) into the tmpfs log file, and no script it runs on a transition calls logger(1): each writes its lines through the
// log() function to the same file. A journald that stops reading then stops no step of a failover (the bed: 14 s of dual hold with -D, no
// takeover and a VIP never released through syslog; with -G -l, a normal takeover).
func TestHA_RHA56_KeepalivedAndItsScriptsLogOffTheJournal(t *testing.T) {
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	n := 0
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		p := renderExample(t, ex)
		dropin, ok := fileText(p, kaDropin)
		if !ok {
			continue
		}
		n++
		for _, w := range []string{"ExecStart=\nExecStart=/usr/sbin/keepalived --dont-fork -G -l\n", "StandardOutput=append:" + paths.HALogFile + "\n"} {
			if !strings.Contains(dropin, w) {
				t.Errorf("%s: drop-in lacks %q:\n%s", ex, w, dropin)
			}
		}
		if strings.Contains(dropin, " -D") {
			t.Errorf("%s: keepalived runs with -D:\n%s", ex, dropin)
		}
		for _, path := range kaRunScripts {
			sh, ok := fileText(p, path)
			if !ok {
				continue
			}
			if strings.Contains(sh, "logger") {
				t.Errorf("%s: %s calls logger", ex, path)
			}
			if strings.Contains(sh, "log ") && !strings.Contains(sh, "log() { printf 'dmz-ha: %s\\n' \"$*\" >> "+paths.HALogFile) {
				t.Errorf("%s: %s logs without the log() function of R-HA-56", ex, path)
			}
		}
	}
	if n < 5 {
		t.Fatalf("only %d HA examples rendered a keepalived drop-in", n)
	}
}

// R-HA-56. TestHA_RHA56_ScriptLogLineIsTheForwardersDmzHa: the log() function, run by /bin/sh, appends one line the forwarder hands to the
// journal as dmz-ha's, the identifier logger -t dmz-ha gave it.
func TestHA_RHA56_ScriptLogLineIsTheForwardersDmzHa(t *testing.T) {
	f := filepath.Join(t.TempDir(), "keepalived.log")
	fn := strings.Replace(haLogFn, paths.HALogFile, f, 1)
	if out, err := exec.Command("/bin/sh", "-c", fn+"\nlog \"conntrackd -f (flush caches) failed\"\nlog two words").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b, _ := os.ReadFile(f)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines %q", lines)
	}
	e := halog.Entry(lines[0])
	got := map[string]string{}
	for _, x := range e {
		got[x.K] = x.V
	}
	if got["SYSLOG_IDENTIFIER"] != "dmz-ha" || got["MESSAGE"] != "conntrackd -f (flush caches) failed" || got["PRIORITY"] != "4" {
		t.Errorf("entry %v", e)
	}
	if lines[1] != "dmz-ha: two words" {
		t.Errorf("second line %q", lines[1])
	}
}

// R-HA-56 (report-129). TestHA_RHA56_StepsTheScriptsStartNeverCallLogger: what notify.sh and wan.sh start on a transition writes to the HA log file
// too. The shaping script's role step on a pair (R-HA-40) logs through its log() to the file, logger only without HA; the shared WAN's dhcpcd hook
// (run on the takeover's lease) never calls logger. Run by /bin/sh, the shaper's log() on a pair appends a dmz-shaping line the forwarder tags.
func TestHA_RHA56_StepsTheScriptsStartNeverCallLogger(t *testing.T) {
	for _, name := range []string{"shaping-vip-ha", "shaping-shared-ha"} {
		_, p := renderShapingCase(t, name)
		s, _ := fileText(p, paths_ShapingScript)
		for _, l := range strings.Split(s, "\n") {
			if strings.Contains(l, "logger") && !strings.HasPrefix(l, "log() { if [ \"$HA\" = 1 ]; then printf 'dmz-shaping: %s\\n' \"$*\" >> "+paths.HALogFile) {
				t.Errorf("%s: shaping.sh calls logger outside its log(): %s", name, l)
			}
		}
		if !strings.Contains(s, "\nHA=1\n") {
			t.Errorf("%s: shaping.sh of a pair is not HA=1", name)
		}
		fn := ""
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "log() {") {
				fn = l
			}
		}
		f := filepath.Join(t.TempDir(), "keepalived.log")
		if out, err := exec.Command("/bin/sh", "-c", "HA=1\n"+strings.Replace(fn, paths.HALogFile, f, 1)+"\nlog \"cannot create ifb4wan0\"").CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		b, _ := os.ReadFile(f)
		if string(b) != "dmz-shaping: cannot create ifb4wan0\n" {
			t.Errorf("%s: log() wrote %q", name, b)
		}
		if e := halog.Entry(strings.TrimSuffix(string(b), "\n")); e[2].V != "dmz-shaping" {
			t.Errorf("%s: the forwarder tags it %v", name, e)
		}
	}
	n := 0
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		hook, ok := fileText(renderExample(t, ex), sharedwanHook)
		if !ok {
			continue
		}
		n++
		if strings.Contains(hook, "logger") {
			t.Errorf("%s: the dhcpcd hook calls logger", ex)
		}
	}
	if n < 3 {
		t.Fatalf("only %d shared-WAN examples rendered the dhcpcd hook", n)
	}
}
