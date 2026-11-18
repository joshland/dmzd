// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// paceHarness runs the pace() function of a rendered wan.sh in sh with a fake clock, a fake sleep and a fake logger, and returns what it said and the STATE
// it ends with. last is the content of the pivot-time file ("" for none), now the clock, state the argument wan.sh was called with, cur the content of
// ha.state ("" for none).
//
// ticket is who holds the newest ticket (R-HA-25 rule 8, the superseded() check): "" or "self" for this call, "other" for a newer call.
func paceHarness(t *testing.T, script, last, now, state, cur string, ticket ...string) (out string) {
	return paceHarnessDir(t, script, last, now, state, cur, "", ticket...)
}

// paceHarnessDir is paceHarness with the direction ("active" or "standby") of the previous pivot, as its record (the `dir=` line of the PIVOT file) says it.
func paceHarnessDir(t *testing.T, script, last, now, state, cur, lastDir string, ticket ...string) (out string) {
	t.Helper()
	pick := func(re string) string {
		m := regexp.MustCompile(re).FindString(script)
		if m == "" {
			t.Fatalf("wan.sh has no %s:\n%s", re, script)
		}
		return m
	}
	min := pick(`(?m)^MIN=.*$`)
	lastDef := pick(`(?m)^LAST=.*$`)
	fn := pick(`(?s)\nsuperseded\(\) \{.*?\n\}\n`) + pick(`(?s)\npace\(\) \{.*?\n\}\n`)
	latestDef := pick(`(?m)^LATEST=.*$`)
	pivotDef := pick(`(?m)^PIVOT=.*$`)
	setTicket := "echo $$ > $LATEST\n"
	if len(ticket) > 0 && ticket[0] == "other" {
		setTicket = "echo 1 > $LATEST\n"
	}
	dir := t.TempDir()
	if last != "" {
		_ = os.WriteFile(filepath.Join(dir, "wan.pivot.at"), []byte(last+"\n"), 0o644)
	}
	if cur != "" {
		_ = os.WriteFile(filepath.Join(dir, "ha.state"), []byte(cur+"\n"), 0o644)
	}
	if lastDir != "" {
		_ = os.WriteFile(filepath.Join(dir, "ha.pivot"), []byte("dir="+lastDir+"\nnotify=1\nack=-\n"), 0o644)
	}
	// the script names /run/dmz and the state file by their real paths: the harness points both into dir
	body := strings.NewReplacer("/run/dmz", dir).Replace("RUN=/run/dmz\n" + min + "\n" + lastDef + "\n" + latestDef + "\n" + pivotDef + "\nSTATE=" + state + "\n" + setTicket +
		"now() { echo " + now + "; }\nlog() { echo \"LOG $*\"; }\nsleep() { echo \"SLEEP $1\"; }\n" + fn + "\npace\necho \"STATE=$STATE\"\n")
	cmd := exec.Command("sh", "-c", body)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s\n%s", err, b, body)
	}
	return string(b)
}

// R-HA-25 rule 8, A-2: the WAN pivot has a minimum interval between runs. A pivot that comes sooner than that after the previous one waits out the rest
// of the interval and then acts on the keepalived state of that moment (notify.sh has written it), so a flap that flips MASTER and BACKUP inside the interval
// costs one pivot to the state it settled in, not one per transition. A pivot after a quiet period, the first pivot and `ha.damping.pivot_min_interval: 0`
// wait for nothing, and STOP (keepalived is going away) is never replaced by the state file.
func TestPivot_RHA25_Rule8_MinimumInterval(t *testing.T) {
	p := renderExample(t, "gateway-ha-shared-wan")
	script, ok := fileText(p, "/usr/lib/dmz/ha/wan.sh")
	if !ok {
		t.Fatal("no wan.sh")
	}
	if !strings.Contains(script, "MIN=5\n") {
		t.Errorf("the default minimum interval is 5 s:\n%s", script)
	}
	if !regexp.MustCompile(`(?m)^pace\s*$`).MatchString(script) || !strings.Contains(script, "wan.pivot.at") {
		t.Errorf("wan.sh does not call pace after the lock and record the end of a pivot:\n%s", script)
	}
	for _, c := range []struct {
		name, last, now, state, cur, want, not string
	}{
		{name: "first pivot waits for nothing", last: "", now: "1000", state: "MASTER", cur: "MASTER", want: "STATE=MASTER", not: "SLEEP"},
		{name: "a quiet period waits for nothing", last: "900", now: "1000", state: "BACKUP", cur: "BACKUP", want: "STATE=BACKUP", not: "SLEEP"},
		{name: "inside the interval waits for the rest", last: "998", now: "1000", state: "MASTER", cur: "MASTER", want: "SLEEP 3.00", not: "STATE=BACKUP"},
		{name: "and acts on the state then, not the one it was called with", last: "998", now: "1000", state: "MASTER", cur: "BACKUP", want: "STATE=BACKUP"},
		{name: "FAULT is replaced too", last: "999", now: "1000", state: "BACKUP", cur: "FAULT", want: "STATE=FAULT"},
		{name: "STOP is never replaced", last: "999", now: "1000", state: "STOP", cur: "MASTER", want: "STATE=STOP"},
		{name: "a state file that says nothing useful keeps the argument", last: "999", now: "1000", state: "MASTER", cur: "garbage", want: "STATE=MASTER"},
		{name: "a clock that went back never waits longer than the interval", last: "5000", now: "1000", state: "MASTER", cur: "MASTER", want: "SLEEP 5.00"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := paceHarness(t, script, c.last, c.now, c.state, c.cur)
			if !strings.Contains(out, c.want) || (c.not != "" && strings.Contains(out, c.not)) {
				t.Errorf("want %q (not %q), got:\n%s", c.want, c.not, out)
			}
			if strings.Contains(c.want, "SLEEP") && !strings.Contains(out, "LOG pivot rate limit") {
				t.Errorf("a pivot that waits says so in the journal:\n%s", out)
			}
		})
	}
	// the interval is a key: ha.damping.pivot_min_interval, 0 switches it off, and the value is in the script
	zero := int64(0)
	doc := renderExampleModel(t, "gateway-ha-shared-wan")
	doc.Ha.Damping = &model.HaDamping{Classes: map[damp.Class]damp.Params{}, Limiter: damp.DefaultLimiter(), PivotMinInterval: &zero}
	off, _ := fileText(Render(doc), "/usr/lib/dmz/ha/wan.sh")
	if !strings.Contains(off, "MIN=0\n") {
		t.Errorf("pivot_min_interval: 0 must render MIN=0:\n%s", off)
	}
	if out := paceHarness(t, off, "999", "1000", "MASTER", "BACKUP"); strings.Contains(out, "SLEEP") || !strings.Contains(out, "STATE=MASTER") {
		t.Errorf("with the interval off nothing waits and the argument stands:\n%s", out)
	}
	thirty := int64(30)
	doc.Ha.Damping.PivotMinInterval = &thirty
	if long, _ := fileText(Render(doc), "/usr/lib/dmz/ha/wan.sh"); !strings.Contains(long, "MIN=30\n") {
		t.Errorf("pivot_min_interval: 30 must render MIN=30:\n%s", long)
	}
}

func renderExampleModel(t *testing.T, name string) *model.Model {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R-HA-25 rule 8: calls queue on the lock and a flap makes several of them (FAULT, BACKUP, MASTER within seconds). Each used to act, after its own wait, on
// the state then in force, so one flap made one pivot per call: a second `up` reset the gratuitous-ARP counter and restarted the burst (the ISP saw 6, the
// counter said 3, the `pivot dir=active` line came 30 s late or never: rig run 288, W.SW7.garp, W.SW7.garp-isp, W.SW8.die.pivot, W.SW4.soft.garp-isp). A call
// that is not the newest MASTER, BACKUP or FAULT leaves the pivot to the newer call; STOP is never skipped.
func TestPivot_RHA25_Rule8_OnlyTheNewestCallActs(t *testing.T) {
	p := renderExample(t, "gateway-ha-shared-wan")
	script, ok := fileText(p, "/usr/lib/dmz/ha/wan.sh")
	if !ok {
		t.Fatal("no wan.sh")
	}
	ticket := strings.Index(script, "echo $$ > $LATEST\n")
	lock, check, pace := strings.Index(script, "flock 9\n"), strings.Index(script, "flock 9\nif superseded; then"), strings.Index(script, "\npace\n")
	if ticket < 0 || !(ticket < lock && lock <= check && check < pace) {
		t.Errorf("wan.sh takes its ticket before it queues on the lock and checks it after the lock and before pace (%d %d %d %d):\n%s", ticket, lock, check, pace, script)
	}
	for _, c := range []struct {
		name, state, ticket string
		acts                bool
	}{
		{"the newest call acts", "MASTER", "self", true},
		{"an older MASTER leaves the pivot", "MASTER", "other", false},
		{"an older BACKUP leaves the pivot", "BACKUP", "other", false},
		{"an older FAULT leaves the pivot", "FAULT", "other", false},
		{"STOP is never skipped", "STOP", "other", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			// inside the interval, so the call waits and is asked again after the wait
			out := paceHarness(t, script, "998", "1000", c.state, c.state, c.ticket)
			acts := strings.Contains(out, "STATE="+c.state)
			if acts != c.acts {
				t.Errorf("acts=%v, want %v:\n%s", acts, c.acts, out)
			}
			if !c.acts && !strings.Contains(out, "superseded") {
				t.Errorf("a call that leaves the pivot says so in the journal:\n%s", out)
			}
		})
	}
}

// R-HA-25 rule 8, rig run 574 (S, the hard failover of the shared-WAN pair, 12.5 s): the standby that takes over from a dead peer first runs a standby pivot (FAULT,
// BACKUP: no WAN to change, the interface is already gone) and then the MASTER pivot, which waited 3.5 s for the interval to pass. A pivot to MASTER after a standby pivot
// has nothing to protect: the WAN was not up, so the ISP cannot see a flap. It waits for nothing; every other pair of pivots still waits.
func TestPivot_RHA25_Rule8_ActiveAfterAStandbyPivotDoesNotWait(t *testing.T) {
	p := renderExample(t, "gateway-ha-shared-wan")
	script, ok := fileText(p, "/usr/lib/dmz/ha/wan.sh")
	if !ok {
		t.Fatal("no wan.sh")
	}
	for _, c := range []struct {
		name, lastDir, state, cur, want, not, ticket string
	}{
		{name: "MASTER after a standby pivot waits for nothing", lastDir: "standby", state: "MASTER", cur: "MASTER", want: "STATE=MASTER", not: "SLEEP"},
		{name: "and says why", lastDir: "standby", state: "MASTER", cur: "MASTER", want: "LOG pivot rate limit skipped"},
		{name: "MASTER after an active pivot still waits (a flap on the WAN)", lastDir: "active", state: "MASTER", cur: "MASTER", want: "SLEEP 3.00"},
		{name: "BACKUP after a standby pivot still waits", lastDir: "standby", state: "BACKUP", cur: "BACKUP", want: "SLEEP 3.00"},
		{name: "BACKUP after an active pivot still waits", lastDir: "active", state: "BACKUP", cur: "BACKUP", want: "SLEEP 3.00"},
		{name: "no record of the last pivot keeps the old behaviour", lastDir: "", state: "MASTER", cur: "MASTER", want: "SLEEP 3.00"},
		{name: "a MASTER call that finds BACKUP in the state file does not wait and acts on BACKUP", lastDir: "standby", state: "MASTER", cur: "BACKUP", want: "STATE=BACKUP", not: "SLEEP"},
		{name: "a MASTER call that is no longer the newest call leaves the pivot to the newer one", lastDir: "standby", state: "MASTER", cur: "MASTER", want: "superseded", ticket: "other"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := paceHarnessDir(t, script, "998", "1000", c.state, c.cur, c.lastDir, c.ticket)
			if !strings.Contains(out, c.want) || (c.not != "" && strings.Contains(out, c.not)) {
				t.Errorf("want %q (not %q), got:\n%s", c.want, c.not, out)
			}
		})
	}
}
