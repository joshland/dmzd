// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestUpdateDDNS_RDNS30_RunsAtOnceAndNeverFailsTheApply: a changed ddns names file notifies `update ddns`, which starts the update unit once and prints each
// name's result from the state file; a failed update or nothing sent is said, and the apply still succeeds.
func TestUpdateDDNS_RDNS30_RunsAtOnceAndNeverFailsTheApply(t *testing.T) {
	later := time.Now().Add(time.Hour).Unix() // written "by the unit" during the apply
	for _, tc := range []struct {
		name  string
		state string
		code  int
		want  []string
	}{
		{"sent", fmt.Sprintf(`{"home.example.com": {"ip": "198.51.100.7", "when": %d, "ok": true, "result": "PENDING C1"}, "old.example.com": {"ip": "198.51.100.7", "when": 1, "ok": true, "result": "x"}}`, later), 0,
			[]string{"ddns: home.example.com: 198.51.100.7 (PENDING C1)"}},
		{"failed", fmt.Sprintf(`{"home.example.com": {"ip": "198.51.100.7", "when": %d, "ok": false, "result": "Route53 answered HTTP 403 AccessDenied: no"}}`, later), 1,
			[]string{"ddns: home.example.com: not updated to 198.51.100.7: Route53 answered HTTP 403 AccessDenied: no", "ddns: the update did not succeed"}},
		{"nothing sent", `{}`, 0, []string{"ddns: no name sent"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/dmz/ddns-names.json", "[]\n", plan.Component("network"), plan.Notify("update ddns"))
			e, fs, run := newEnv(t, p, Extras{}, nil)
			var out bytes.Buffer
			e.Out = &out
			fs.MkdirAll("/var/lib/dmz")
			if err := fs.WriteFile("/var/lib/dmz/ddns.json", []byte(tc.state), 0o644); err != nil {
				t.Fatal(err)
			}
			run.On(`^systemctl start dmz-ddns-update.service$`, Result{Code: tc.code})
			apply(t, e)
			if n := len(run.Ran("systemctl start dmz-ddns-update.service")); n != 1 {
				t.Errorf("the update ran %d times", n)
			}
			for _, w := range tc.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
			if strings.Contains(out.String(), "old.example.com") {
				t.Errorf("an older update was printed:\n%s", out.String())
			}
		})
	}
	// unchanged names: no notification, no update
	p := &plan.Plan{}
	p.AddFile("/etc/dmz/ddns-names.json", "[]\n", plan.Component("network"), plan.Notify("update ddns"))
	e, _, _ := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	e2, _, run := newEnvOn(t, e.FS.(*MemFS), p, Extras{}, nil) // the second apply of the same names
	apply(t, e2)
	if len(run.Ran("systemctl start dmz-ddns-update.service")) != 0 {
		t.Error("the update ran although the names did not change")
	}
}
