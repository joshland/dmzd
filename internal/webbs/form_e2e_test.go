// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// formBrowser opens the form of a flow in headless Chromium, runs the page script's steps (e2e/form.mjs) and returns what they answered.
type formResult struct {
	Result struct {
		JS, Paired                                                        bool
		PreCount                                                          int
		Pre0, Pre1, PreGarbage                                            *string
		DraftChanged, DraftHasNew                                         bool
		DraftText                                                         string
		ZoneHidden0, ZoneHidden1, ZoneHidden2, ZoneFocus, ZoneNameCleared bool
		NoDraftError                                                      bool
	}
	Requests []struct {
		Method, URL string
		Body        bool
	}
	Errors []string
	Fatal  string
}

func browseForm(t *testing.T, f *flow) formResult {
	t.Helper()
	if testing.Short() {
		t.Skip("browser test: skipped with -short")
	}
	chromium, err := exec.LookPath("chromium")
	if err != nil {
		skipOrFail(t, "chromium is not installed")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		skipOrFail(t, "node is not installed")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.h.ServeHTTP)) // the real server is HTTPS, and its origin check is against https
	defer srv.Close()
	out, err := exec.Command(node, "e2e/form.mjs", chromium, srv.URL, f.ck.Name, f.ck.Value).Output()
	if err != nil {
		t.Fatalf("browser script: %v%s", err, e2eDetail(err, out))
	}
	var res formResult
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("result: %v: %.300s", err, out)
	}
	if res.Fatal != "" {
		t.Fatal(res.Fatal)
	}
	return res
}

func checkFormScript(t *testing.T, res formResult, paired bool) {
	t.Helper()
	r := res.Result
	if !r.JS || r.Paired != paired {
		t.Errorf("js %v paired %v (want paired %v)", r.JS, r.Paired, paired)
	}
	if r.PreCount == 0 || r.Pre0 == nil || r.Pre1 == nil || *r.Pre1 != "172.16.5." {
		t.Errorf("the fixed text beside the LAN network must follow the field: %d spans, before %v, after %v (want 172.16.5.)", r.PreCount, r.Pre0, r.Pre1)
	}
	if r.PreGarbage == nil || *r.PreGarbage != "" {
		t.Errorf("a field that is not a network leaves no fixed text: %v", r.PreGarbage)
	}
	// the draft is the YAML when the form validates and the reasons when it does not: with the LAN moved to another network and the DHCP range left on the old one it is the
	// reasons, so what must hold is that the pane was refreshed with something that names the new network or says what is wrong
	if !r.DraftChanged || !r.NoDraftError || !(r.DraftHasNew || strings.Contains(r.DraftText, "172.16.5") || strings.Contains(strings.ToLower(r.DraftText), "valid")) {
		t.Errorf("the draft beside the form must follow the form: changed %v, no error %v, text %q", r.DraftChanged, r.NoDraftError, r.DraftText)
	}
	if !r.ZoneHidden0 || r.ZoneHidden1 || !r.ZoneFocus || !r.ZoneHidden2 || !r.ZoneNameCleared {
		t.Errorf("zones: hidden at first %v, shown after Add %v (focus %v), hidden again after remove %v, name cleared %v", r.ZoneHidden0, r.ZoneHidden1, r.ZoneFocus, r.ZoneHidden2, r.ZoneNameCleared)
	}
	if len(res.Errors) > 0 {
		t.Errorf("console errors (a CSP refusal shows here): %v", res.Errors)
	}
	posts := 0
	for _, q := range res.Requests {
		if q.Method == "POST" {
			posts++
			if !strings.HasSuffix(q.URL, "/draft") {
				t.Errorf("the page script posted to %s: only /draft is allowed", q.URL)
			}
		}
	}
	if posts == 0 {
		t.Error("the script never refreshed the draft")
	}
}

// R-WEB-17, in a browser: the form's script keeps the fixed text of each network in step with its field, refreshes the draft beside the form with a post to /draft only, and adds and
// removes zones. Skipped without chromium and node.
func TestForm_RWEB17_BrowserScript(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	checkFormScript(t, browseForm(t, f), false)
}

// R-WEB-24, in a browser: the same on the paired page, where each node has its own column and the fixed text of the peer's fields follows the plan too.
func TestForm_RWEB24_BrowserScriptPaired(t *testing.T) {
	a, _, _ := pairUp(t)
	checkFormScript(t, browseForm(t, a), true)
}

// skipOrFail is the clean skip of a browser test without its tools; DMZD_REQUIRE_BROWSER=1 (the CI job that installs them) makes it a failure, so a red job says it could not run.
func skipOrFail(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("DMZD_REQUIRE_BROWSER") == "1" {
		t.Fatal(why)
	}
	t.Skip(why)
}
