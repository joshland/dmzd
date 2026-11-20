// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

// The end-to-end harness of R-WEB-45: the real handlers and templates, no browser. A page is parsed for its forms and the fields a browser would send
// (inputs, hidden fields, textareas, selects, checked boxes), and a form is posted urlencoded exactly so.

var (
	formRE     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	tagRE      = regexp.MustCompile(`(?is)<(input|textarea|select|button)\b([^>]*)>`)
	attrRE     = regexp.MustCompile(`(?is)([a-zA-Z-]+)\s*=\s*"([^"]*)"`)
	textareaRE = regexp.MustCompile(`(?is)<textarea\b([^>]*)>(.*?)</textarea>`)
	selectRE   = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
)

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRE.FindAllStringSubmatch(s, -1) {
		m[strings.ToLower(a[1])] = html.UnescapeString(a[2])
	}
	if strings.Contains(strings.ToLower(attrRE.ReplaceAllString(s, "")), "checked") {
		m["checked"] = "checked"
	}
	return m
}

// pageForm is one form of a rendered page.
type pageForm struct {
	Action string
	Fields url.Values
}

// formsOf parses every form of a page, the way a browser's submit would collect it (the first submit button is not included: the default action is used;
// press adds a button's formaction).
func formsOf(page string) []pageForm {
	var out []pageForm
	for _, fm := range formRE.FindAllStringSubmatch(page, -1) {
		a := attrs(fm[1])
		pf := pageForm{Action: a["action"], Fields: url.Values{}}
		body := fm[2]
		for _, ta := range textareaRE.FindAllStringSubmatch(body, -1) {
			ta0 := attrs(ta[1])
			if n := ta0["name"]; n != "" {
				txt := ta[2]
				pf.Fields.Add(n, html.UnescapeString(strings.TrimPrefix(strings.TrimPrefix(txt, "\r\n"), "\n")))
			}
		}
		rest := textareaRE.ReplaceAllString(body, "")
		for _, sel := range selectRE.FindAllStringSubmatch(rest, -1) {
			n := attrs(sel[1])["name"]
			for _, op := range regexp.MustCompile(`(?is)<option\b([^>]*)>(.*?)(?:</option>|$)`).FindAllStringSubmatch(sel[2], -1) {
				oa := attrs(op[1])
				if _, ok := oa["selected"]; ok || oa["checked"] != "" || strings.Contains(strings.ToLower(op[1]), "selected") {
					v, has := oa["value"]
					if !has {
						v = html.UnescapeString(strings.TrimSpace(op[2]))
					}
					pf.Fields.Set(n, v)
				}
			}
		}
		rest = selectRE.ReplaceAllString(rest, "")
		for _, t := range tagRE.FindAllStringSubmatch(rest, -1) {
			if strings.EqualFold(t[1], "input") {
				ia := attrs(t[2])
				n := ia["name"]
				if n == "" {
					continue
				}
				switch strings.ToLower(ia["type"]) {
				case "checkbox", "radio":
					if ia["checked"] == "" {
						continue
					}
					v, ok := ia["value"]
					if !ok {
						v = "on"
					}
					pf.Fields.Add(n, v)
				case "submit", "button", "file":
				default:
					pf.Fields.Add(n, ia["value"])
				}
			}
		}
		out = append(out, pf)
	}
	return out
}

// formAt is the form of a page whose action is the given one; the editor's save button is the same form with formaction /edit/save.
func formAt(t *testing.T, page, action string) pageForm {
	t.Helper()
	for _, f := range formsOf(page) {
		if f.Action == action {
			return f
		}
	}
	// a button with formaction posts the form it is in
	if i := strings.Index(page, `formaction="`+action+`"`); i >= 0 {
		for _, f := range formsOf(page) {
			if f.Action != "" {
				g := pageForm{Action: action, Fields: f.Fields}
				return g
			}
		}
	}
	t.Fatalf("no form with action %s in the page:\n%.400s", action, page)
	return pageForm{}
}

// bareStatusText is what a refusal must never be: the status text of net/http and nothing else.
func bareRefusal(rec *httptest.ResponseRecorder) bool {
	b := strings.TrimSpace(rec.Body.String())
	if rec.Code < 400 {
		return false
	}
	switch b {
	case "bad request", "forbidden", "internal error", "stopped", "Bad Request", "Request Entity Too Large":
		return true
	}
	return !strings.Contains(b, "<html") // a refusal is a rendered page
}

// okResponse fails on a bare refusal or a 5xx, and returns the body; a 4xx page that renders is allowed only where the caller says so.
func okResponse(t *testing.T, what string, rec *httptest.ResponseRecorder, allow4xx bool) string {
	t.Helper()
	b := rec.Body.String()
	if rec.Code >= 500 {
		t.Errorf("%s: status %d:\n%.300s", what, rec.Code, b)
	}
	if bareRefusal(rec) {
		t.Errorf("%s: a bare refusal (%d %q), not a page that says what to do", what, rec.Code, strings.TrimSpace(b))
	}
	if rec.Code >= 400 && !allow4xx {
		t.Errorf("%s: status %d, want a page:\n%.300s", what, rec.Code, b)
	}
	if rec.Code >= 400 && !strings.Contains(b, "Nothing was changed") && !strings.Contains(b, "restart") && !strings.Contains(b, "Restart") && !strings.Contains(b, "Open the address") && !strings.Contains(b, "Start dmzd-webbs") {
		t.Errorf("%s: the refusal does not say what to do:\n%.300s", what, b)
	}
	return b
}

// post sends a parsed form as a browser does.
func (f *flow) postForm(pf pageForm) *httptest.ResponseRecorder {
	return f.do(http.MethodPost, pf.Action, pf.Fields, map[string]string{"Origin": "https://127.0.0.1:8444", "Host": "127.0.0.1:8444", "Sec-Fetch-Site": "same-origin"})
}

// convOut is the browser migrator's result for a fixture (the same Convert the wasm module runs).
type convOut struct {
	YAML, Report string
}

func fixturePath(name string) string {
	return filepath.Join("..", "migrate", "opnsense", "testdata", name)
}

func convertFixture(t *testing.T, name string, macs map[string]string, node string) convOut {
	t.Helper()
	b, err := os.ReadFile(fixturePath(name))
	if err != nil {
		t.Skip(err)
	}
	return convertBytes(t, b, macs, node)
}

func convertBytes(t *testing.T, b []byte, macs map[string]string, node string) convOut {
	t.Helper()
	res, err := opnsense.Convert(b, opnsense.Options{MACs: macs, Node: node, Source: "config.xml", Page: true})
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	return convOut{res.YAML, res.Report.Markdown()}
}

// loadConverted is what the import page's script does at its end: a hidden form posted to /edit/load (R-WEB-16).
func (f *flow) loadConverted(a, b convOut) *httptest.ResponseRecorder {
	v := url.Values{"yaml": {a.YAML}, "report": {a.Report}}
	if b.YAML != "" {
		v.Set("yaml_peer", b.YAML)
	}
	return f.postForm(pageForm{Action: "/edit/load", Fields: v})
}
