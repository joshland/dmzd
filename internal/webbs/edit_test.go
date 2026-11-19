// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func editYAML(t *testing.T, f Form) string {
	t.Helper()
	b, msgs, err := Draft(f)
	if err != nil || len(msgs) > 0 || b == nil {
		t.Fatalf("draft: %v %v", err, msgs)
	}
	return string(b)
}

// R-WEB-32 (Q-WEB-2, option C): the converted file opens in webbs as a whole document to review and edit; Check validates it with the same rules as the CLI and
// says what is wrong; Save writes it (and only a valid one) where the form's save does, and tells the console, which offers the install.
func TestEdit_RWEB32_LoadCheckSave(t *testing.T) {
	f := newFlow(t, 3)
	if rec := f.do(http.MethodGet, "/edit", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("without a session = %d, want a redirect to /login", rec.Code)
	}
	f.login("testcode")
	good := editYAML(t, standalone())
	// nothing loaded yet: an empty editor that says where the text comes from
	body := f.do(http.MethodGet, "/edit", nil, nil).Body.String()
	if !strings.Contains(body, "Review and edit") || !strings.Contains(body, `href="/import"`) {
		t.Errorf("the empty editor does not point at the import:\n%s", body)
	}
	// load: the converted file and its report arrive by an explicit post and are shown
	rec := f.do(http.MethodPost, "/edit/load", url.Values{"yaml": {good}, "report": {"# Migration report\n3 mapped"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/edit" {
		t.Fatalf("load = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	body = f.do(http.MethodGet, "/edit", nil, nil).Body.String()
	if !strings.Contains(body, html.EscapeString(good[:60])) || !strings.Contains(body, "3 mapped") || !strings.Contains(body, `name="yaml"`) {
		t.Errorf("the loaded file and report are not on the page:\n%.600s", body)
	}
	// check: an edit that breaks it is reported with the validator's own words, and nothing is written
	bad := strings.Replace(good, "address: 10.10.0.1/24", "address: 10.10.0.1", 1)
	body = f.do(http.MethodPost, "/edit/check", url.Values{"yaml": {bad}}, nil).Body.String()
	if !strings.Contains(body, "Not valid yet") || !strings.Contains(body, "lan.address") {
		t.Errorf("check of an invalid edit:\n%.800s", body)
	}
	if !strings.Contains(body, html.EscapeString(bad[:60])) {
		t.Error("the admin's text must stay in the editor after a check")
	}
	if body = f.do(http.MethodPost, "/edit/check", url.Values{"yaml": {good}}, nil).Body.String(); !strings.Contains(body, "Valid") || strings.Contains(body, "Not valid yet") {
		t.Errorf("check of a valid file:\n%.800s", body)
	}
	// save: invalid is refused and nothing is written; valid is written exactly as posted and reported to Run
	if rec := f.do(http.MethodPost, "/edit/save", url.Values{"yaml": {bad}}, nil); !strings.Contains(rec.Body.String(), "Not valid yet") {
		t.Errorf("save of an invalid file:\n%.400s", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(f.out, "gateway.yml")); err == nil {
		t.Fatal("an invalid file was written")
	}
	rec = f.do(http.MethodPost, "/edit/save", url.Values{"yaml": {good}}, nil)
	if !strings.Contains(rec.Body.String(), "Saved") || !strings.Contains(rec.Body.String(), filepath.Join(f.out, "gateway.yml")) {
		t.Errorf("save of a valid file:\n%.600s", rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(f.out, "gateway.yml"))
	if err != nil || string(got) != good {
		t.Errorf("the written file differs from the edited one: %v", err)
	}
	select {
	case s := <-f.s.saved:
		if s.Path != filepath.Join(f.out, "gateway.yml") {
			t.Errorf("Run was told %q", s.Path)
		}
	default:
		t.Error("the console was not told about the save")
	}
}

// R-WEB-32, R-WEB-3: the editor's posts are the page's own: another site's post is refused, a post without a session goes to the login.
func TestEdit_RWEB32_PostsAreGuarded(t *testing.T) {
	f := newFlow(t, 5)
	post := func(path, origin string, session bool) int {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"yaml": {"x: 1"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = "127.0.0.1:8444"
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if session {
			req.AddCookie(f.ck)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, p := range []string{"/edit/load", "/edit/check", "/edit/save"} {
		if got := post(p, "", false); got != http.StatusSeeOther {
			t.Errorf("%s without a session = %d", p, got)
		}
	}
	f.login("testcode")
	for _, p := range []string{"/edit/load", "/edit/check", "/edit/save"} {
		if got := post(p, "https://evil.example", true); got != http.StatusForbidden {
			t.Errorf("%s from another site = %d, want 403", p, got)
		}
	}
}

// R-WEB-32, R-WEB-23: with a peer paired the editor holds both nodes' files; Check validates both and says which one is wrong; Save sends the peer its file first and
// writes this node's only after the peer has saved.
func TestEdit_RWEB32_APairHasTwoFiles(t *testing.T) {
	a, b, l := pairUp(t)
	f0, f1 := pairForms(pairedPost(l))
	y0, y1 := editYAML(t, f0), editYAML(t, f1)
	rec := a.do(http.MethodPost, "/edit/load", url.Values{"yaml": {y0}, "yaml_peer": {y1}, "report": {"r"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("load = %d", rec.Code)
	}
	body := a.do(http.MethodGet, "/edit", nil, nil).Body.String()
	if !strings.Contains(body, `name="yaml_peer"`) || !strings.Contains(body, "fw2") {
		t.Errorf("the pair's second file is not offered:\n%.600s", body)
	}
	badPeer := strings.Replace(y1, "address: 10.10.0.3/24", "address: 10.10.0.3", 1)
	body = a.do(http.MethodPost, "/edit/check", url.Values{"yaml": {y0}, "yaml_peer": {badPeer}}, nil).Body.String()
	if !strings.Contains(body, "Not valid yet") || !strings.Contains(body, "fw2") {
		t.Errorf("a bad peer file must be reported and named:\n%.800s", body)
	}
	if rec := a.do(http.MethodPost, "/edit/save", url.Values{"yaml": {y0}, "yaml_peer": {badPeer}}, nil); strings.Contains(rec.Body.String(), "Saved") {
		t.Error("a pair with an invalid peer file was saved")
	}
	if _, err := os.Stat(filepath.Join(a.out, "gateway.yml")); err == nil {
		t.Fatal("this node's file was written although the peer's was invalid")
	}
	rec = a.do(http.MethodPost, "/edit/save", url.Values{"yaml": {y0}, "yaml_peer": {y1}}, nil)
	if !strings.Contains(rec.Body.String(), "Saved") {
		t.Fatalf("save of a valid pair:\n%.600s", rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(a.out, "gateway.yml")); err != nil || string(got) != y0 {
		t.Errorf("this node's file: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(b.out, "gateway.yml")); err != nil || string(got) != y1 {
		t.Errorf("the peer's file was not written as edited: %v", err)
	}
}

// R-WEB-44: the editor shows the admin's changes against the converted file, line by line; no change says so; a file that was not converted has no diff.
func TestEdit_RWEB44_DiffAgainstTheConvertedFile(t *testing.T) {
	tab := []struct{ name, a, b, want string }{
		{"same", "a\nb\n", "a\nb\n", ""},
		{"changed line", "a\nb\nc\n", "a\nB\nc\n", "@@ line 1 @@\n  a\n- b\n+ B\n  c\n"},
		{"added", "a\n", "a\nz\n", "@@ line 1 @@\n  a\n+ z\n"},
		{"removed", "a\nz\n", "a\n", "@@ line 1 @@\n  a\n- z\n"},
	}
	for _, c := range tab {
		if got := lineDiff(c.a, c.b, 2); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	f := newFlow(t, 3)
	f.login("testcode")
	good := editYAML(t, standalone())
	f.do(http.MethodPost, "/edit/load", url.Values{"yaml": {good}}, nil)
	body := f.do(http.MethodGet, "/edit", nil, nil).Body.String()
	if !strings.Contains(body, "No changes: the file is as converted.") {
		t.Errorf("an untouched file does not say so:\n%s", body)
	}
	edited := strings.Replace(good, "\n", "\n# note by the admin\n", 1)
	b := html.UnescapeString(f.do(http.MethodPost, "/edit/check", url.Values{"yaml": {edited}}, nil).Body.String())
	if !strings.Contains(b, "+ # note by the admin") || strings.Contains(b, "No changes: the file is as converted.") {
		t.Errorf("the change is not shown as an added line:\n%s", b)
	}
	g := newFlow(t, 3)
	g.login("testcode")
	if b := g.do(http.MethodPost, "/edit/check", url.Values{"yaml": {good}}, nil).Body.String(); strings.Contains(b, "Changes against the converted file") {
		t.Errorf("a pasted file has a diff view")
	}
}
