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
func paceHarness(t *testing.T, script, last, now, state, cur string) (out string) {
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
	fn := pick(`(?s)\npace\(\) \{.*?\n\}\n`)
	dir := t.TempDir()
	if last != "" {
		_ = os.WriteFile(filepath.Join(dir, "wan.pivot.at"), []byte(last+"\n"), 0o644)
	}
	if cur != "" {
		_ = os.WriteFile(filepath.Join(dir, "ha.state"), []byte(cur+"\n"), 0o644)
	}
	// the script names /run/dmz and the state file by their real paths: the harness points both into dir
	body := strings.NewReplacer("/run/dmz", dir).Replace("RUN=/run/dmz\n" + min + "\n" + lastDef + "\nSTATE=" + state + "\n" +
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
