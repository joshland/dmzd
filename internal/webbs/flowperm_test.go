// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R-WEB-45: the whole migrate-and-pair flow, driven through the real handlers and templates, page by page. No response is a bare status text or a 5xx; every
// refusal is a page that says what is wrong and what to do.

var permMACs = map[string]map[string]string{
	"all":     {"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ha0": "02:00:00:00:00:03", "vtnet0": "02:00:00:00:00:01", "vtnet1": "02:00:00:00:00:02"},
	"partial": {"ix1": "02:00:00:00:00:02"},
	"none":    nil,
}

// padYAML adds comment lines to a converted file until it is n bytes: a large configuration, to size the posted forms.
func padYAML(y string, n int) string {
	if len(y) >= n {
		return y
	}
	var b strings.Builder
	b.WriteString(y)
	line := "# " + strings.Repeat("padding for the size of the posted form ", 2) + "\n"
	for b.Len() < n {
		b.WriteString(line)
	}
	return b.String()
}

// padXML makes an export n bytes with comments: it only has to convert, it is never posted (R-WEB-16).
func padXML(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	for _, root := range []string{"\n<pfsense>", "\n<opnsense>"} {
		if i := bytes.Index(b, []byte(root)); i >= 0 {
			i += len(root)
			pad := "<!-- " + strings.Repeat("x", n-len(b)-10) + " -->\n"
			return append(append(append([]byte{}, b[:i]...), pad...), b[i:]...)
		}
	}
	return b
}

func TestFlowPerm_RWEB45_SourceTopologyFilesSizesMappings(t *testing.T) {
	sources := []struct{ name, file string }{
		{"opnsense-pair", "pair.xml"},
		{"opnsense-nat", "nat-routes.xml"},
		{"pfsense", "pfsense.xml"},
	}
	for _, src := range sources {
		for _, paired := range []bool{false, true} {
			for _, files := range []int{1, 2, 3} {
				for _, mac := range []string{"all", "partial", "none"} {
					// the large ones only where they add something: the editor's work grows with the file, and -race multiplies it
					sizes := []int{0}
					if src.name == "opnsense-pair" && files == 2 && mac == "all" {
						sizes = []int{0, 100 << 10}
						if paired {
							sizes = append(sizes, 2<<20) // a 2 MB export (converted in the browser) with a 100 KB converted file
						}
					}
					for _, size := range sizes {
						name := fmt.Sprintf("%s/paired=%v/files=%d/macs=%s/xml+yaml=%d", src.name, paired, files, mac, size)
						t.Run(name, func(t *testing.T) {
							raw, err := os.ReadFile(fixturePath(src.file))
							if err != nil {
								t.Skip(err)
							}
							var f *flow
							if paired {
								f, _, _ = pairUp(t)
							} else {
								f = newFlow(t, 3)
								f.login("testcode")
							}
							xml := padXML(raw, size)
							mine := convertBytes(t, xml, permMACs[mac], "a")
							mine.YAML = padYAML(mine.YAML, min(size, 100<<10))
							var peer convOut
							if files >= 2 {
								peer = convertBytes(t, xml, permMACs[mac], "b")
								peer.YAML = padYAML(peer.YAML, min(size, 100<<10))
							}
							v := url.Values{"yaml": {mine.YAML}, "report": {mine.Report}}
							if peer.YAML != "" {
								v.Set("yaml_peer", peer.YAML)
							}
							if files >= 3 {
								v.Set("yaml_third", "ignored") // a third file is a client matter: the page keeps the first two
							}
							rec := f.postForm(pageForm{Action: "/edit/load", Fields: v})
							if rec.Code != http.StatusSeeOther {
								okResponse(t, "load", rec, false)
								t.Fatalf("load = %d", rec.Code)
							}
							page := okResponse(t, "GET /edit", f.do(http.MethodGet, "/edit", nil, nil), false)
							// check, then save, with the form as the page emitted it
							chk := okResponse(t, "check", f.postForm(formAt(t, page, "/edit/check")), false)
							if !strings.Contains(chk, "Valid") && !strings.Contains(chk, "Not valid yet") {
								t.Errorf("a check says neither valid nor not valid:\n%.300s", chk)
							}
							sav := okResponse(t, "save", f.postForm(formAt(t, page, "/edit/save")), false)
							if strings.Contains(chk, "Not valid yet") {
								// every problem is a rendered message; a placeholder has a hint of what to do
								if strings.Contains(chk, "FILL-IN-MAC-OF-") && !strings.Contains(chk, "What to do") {
									t.Errorf("a MAC placeholder has no hint:\n%.500s", chk)
								}
								if strings.Contains(sav, "Saved.") {
									t.Error("an invalid file was saved")
								}
							}
						})
					}
				}
			}
		}
	}
}

// the editor's own actions, on a valid single-node file
func TestFlowPerm_RWEB45_EditActions(t *testing.T) {
	good := editYAML(t, standalone())
	setup := func(t *testing.T) (*flow, string) {
		f := newFlow(t, 3)
		f.login("testcode")
		if rec := f.loadConverted(convOut{YAML: good, Report: "r"}, convOut{}); rec.Code != http.StatusSeeOther {
			t.Fatalf("load = %d", rec.Code)
		}
		return f, okResponse(t, "GET /edit", f.do(http.MethodGet, "/edit", nil, nil), false)
	}
	t.Run("save without change", func(t *testing.T) {
		f, page := setup(t)
		if b := okResponse(t, "save", f.postForm(formAt(t, page, "/edit/save")), false); !strings.Contains(b, "Saved.") {
			t.Errorf("not saved:\n%.400s", b)
		}
	})
	t.Run("edit then save", func(t *testing.T) {
		f, page := setup(t)
		pf := formAt(t, page, "/edit/save")
		pf.Fields.Set("yaml", strings.Replace(good, "hostname: fw-a", "hostname: fw-edited", 1))
		if b := okResponse(t, "save", f.postForm(pf), false); !strings.Contains(b, "Saved.") {
			t.Errorf("not saved:\n%.400s", b)
		}
		if got, _ := os.ReadFile(filepath.Join(f.out, "gateway.yml")); !strings.Contains(string(got), "fw-edited") {
			t.Error("the edit was not written")
		}
	})
	t.Run("invalid edit then fix", func(t *testing.T) {
		f, page := setup(t)
		pf := formAt(t, page, "/edit/save")
		pf.Fields.Set("yaml", strings.Replace(good, "address: 10.10.0.1/24", "address: 10.10.0.1", 1))
		b := okResponse(t, "bad save", f.postForm(pf), false)
		if !strings.Contains(b, "Not valid yet") || !strings.Contains(b, "lan.address") {
			t.Errorf("an invalid edit is not explained:\n%.400s", b)
		}
		// the page returned is the way on: its form, posted as is after the fix
		pf2 := formAt(t, b, "/edit/save")
		pf2.Fields.Set("yaml", good)
		if b := okResponse(t, "fixed save", f.postForm(pf2), false); !strings.Contains(b, "Saved.") {
			t.Errorf("the fix was not saved:\n%.400s", b)
		}
	})
	t.Run("double submit and back-button re-post", func(t *testing.T) {
		f, page := setup(t)
		pf := formAt(t, page, "/edit/save")
		for i := 0; i < 2; i++ {
			if b := okResponse(t, "save again", f.postForm(pf), false); !strings.Contains(b, "Saved.") {
				t.Errorf("save %d:\n%.300s", i, b)
			}
		}
		// the old check form posted again after the save
		okResponse(t, "old check", f.postForm(formAt(t, page, "/edit/check")), false)
		// the old load form posted again replaces the editor and still redirects
		if rec := f.loadConverted(convOut{YAML: good}, convOut{}); rec.Code != http.StatusSeeOther {
			t.Errorf("re-load = %d", rec.Code)
		}
	})
	t.Run("empty and garbage posts", func(t *testing.T) {
		f, _ := setup(t)
		okResponse(t, "empty check", f.postForm(pageForm{Action: "/edit/check", Fields: url.Values{}}), false)
		okResponse(t, "empty save", f.postForm(pageForm{Action: "/edit/save", Fields: url.Values{}}), false)
		okResponse(t, "garbage yaml", f.postForm(pageForm{Action: "/edit/save", Fields: url.Values{"yaml": {"a: [unclosed"}}}), false)
	})
}

// a body over a route's cap is a page that names the limit (R-WEB-45), and the small forms keep their small cap
func TestFlowPerm_RWEB45_LimitsPerRoute(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	big := url.Values{"yaml": {strings.Repeat("x", int(editBodyLimit)+10)}}
	rec := f.postForm(pageForm{Action: "/edit/check", Fields: big})
	b := okResponse(t, "oversize edit", rec, true)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(b, "32 MiB") || !strings.Contains(b, "Nothing was changed") {
		t.Errorf("oversize edit = %d:\n%.400s", rec.Code, b)
	}
	rec = f.postForm(pageForm{Action: "/draft", Fields: url.Values{"hostname": {strings.Repeat("x", 70<<10)}}})
	b = okResponse(t, "oversize draft", rec, true)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(b, "64 KiB") {
		t.Errorf("oversize draft = %d:\n%.400s", rec.Code, b)
	}
	// the editor takes a 12 MiB post (24 MiB urlencoded)
	rec = f.postForm(pageForm{Action: "/edit/check", Fields: url.Values{"yaml": {strings.Repeat("# c\n", 3<<20)}}})
	if rec.Code != http.StatusOK {
		t.Errorf("12 MiB edit = %d", rec.Code)
	}
}

// every non-2xx response is in the log with route, status and a reason, and nothing else (R-WEB-45)
func TestFlowPerm_RWEB45_RefusalsAreLogged(t *testing.T) {
	home := t.TempDir()
	act, err := OpenActivity(home)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", Attempts: 3, Activity: act})
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes()}
	f.login("testcode")
	secret := "SECRET-FORM-VALUE"
	f.postForm(pageForm{Action: "/draft", Fields: url.Values{"hostname": {secret + strings.Repeat("x", 70<<10)}}})
	f.do(http.MethodPost, "/edit/check", url.Values{"yaml": {secret}}, map[string]string{"Origin": "https://evil.example"})
	log, _ := os.ReadFile(filepath.Join(ActivityDir(home), activityLogName))
	l := string(log)
	for _, w := range []string{"http-refused", "route=/draft", "status=413", "route=/edit/check", "status=403"} {
		if !strings.Contains(l, w) {
			t.Errorf("log lacks %q:\n%s", w, l)
		}
	}
	if strings.Contains(l, secret) {
		t.Error("a form value is in the log")
	}
}

// a session does not expire by idleness; the server stops instead (its Run), and the page of a stopped server is the browser's own
func TestFlowPerm_RWEB45_IdleDoesNotDropTheSession(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	good := editYAML(t, standalone())
	f.loadConverted(convOut{YAML: good}, convOut{})
	f.s.mu.Lock()
	f.s.last = time.Now().Add(-25 * time.Minute)
	f.s.mu.Unlock()
	okResponse(t, "edit after 25 minutes", f.do(http.MethodGet, "/edit", nil, nil), false)
}

// a restart loses the session and the editor's text; the old forms post to a login that leads back, and the editor is empty with the way to the import
func TestFlowPerm_RWEB45_RestartMidFlow(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	good := editYAML(t, standalone())
	f.loadConverted(convOut{YAML: good}, convOut{})
	page := okResponse(t, "GET /edit", f.do(http.MethodGet, "/edit", nil, nil), false)
	old := formAt(t, page, "/edit/check")
	g := newFlow(t, 3) // the same state dir would hold only the step file: the text is in memory by design
	rec := g.postForm(old)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Errorf("an old form after a restart = %d %q, want a redirect to the login", rec.Code, rec.Header().Get("Location"))
	}
	g.login("testcode")
	b := okResponse(t, "editor after restart", g.do(http.MethodGet, "/edit", nil, nil), false)
	if !strings.Contains(b, `href="/import"`) {
		t.Errorf("the empty editor does not lead back to the import:\n%.400s", b)
	}
	// and the old form, posted now, still works: the text is in the form
	okResponse(t, "old check after login", g.postForm(old), false)
}

// R-WEB-45, Q-WEB-5 (open): a converted HA file whose ha0 has no MAC on a two-NIC box is a page that says why and what is missing
func TestFlowPerm_RWEB45_TwoNICBoxWithoutAnHALink(t *testing.T) {
	root := t.TempDir()
	for _, n := range []struct{ name, mac string }{{"eth0", "02:00:00:00:00:01"}, {"eth1", "02:00:00:00:00:02"}} {
		d := filepath.Join(root, n.name)
		_ = os.MkdirAll(filepath.Join(d, "device"), 0o755)
		_ = os.WriteFile(filepath.Join(d, "address"), []byte(n.mac+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "carrier"), []byte("1\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "operstate"), []byte("up\n"), 0o644)
	}
	old := importNICRoot
	importNICRoot = root
	t.Cleanup(func() { importNICRoot = old })
	f := newFlow(t, 3)
	f.login("testcode")
	c := convertFixture(t, "pair.xml", map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02"}, "a")
	f.loadConverted(c, convOut{})
	page := okResponse(t, "GET /edit", f.do(http.MethodGet, "/edit", nil, nil), false)
	b := okResponse(t, "check", f.postForm(formAt(t, page, "/edit/check")), false)
	for _, w := range []string{"FILL-IN-MAC-OF-ha0", "What to do", "Q-WEB-5", "fewer than three"} {
		if !strings.Contains(b, w) {
			t.Errorf("the page lacks %q:\n%.1500s", w, b)
		}
	}
}
