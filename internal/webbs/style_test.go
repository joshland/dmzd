// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// R-WEB-17: the pages' one style sheet is the dmzd design system (tokens, then components) and the webbs layer on top of it, and the layer keeps the
// design's rules: every color is a token, every corner square, no soft shadow, gradient blur or glow.
func TestStyle_RWEB17_DesignSystemSheet(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	rec := f.do(http.MethodGet, "/style.css", nil, nil)
	css := rec.Body.String()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("content type %q", ct)
	}
	tok, comp, layer := strings.Index(css, "--dz-paper:"), strings.Index(css, ".dz-btn {"), strings.Index(css, "the webbs layer")
	if tok < 0 || comp < 0 || layer < 0 || !(tok < comp && comp < layer) {
		t.Fatalf("the sheet is tokens (%d), then components (%d), then the webbs layer (%d)", tok, comp, layer)
	}
	if !strings.Contains(css, `@media (prefers-color-scheme: dark) { :root:not([data-theme="ice"])`) || !strings.Contains(css, "--dz-paper: #111a1c;") {
		t.Error("a browser that prefers dark gets the design's Night values")
	}
	own := styleCSS + editCSS + flowCSS
	for _, c := range []struct {
		what string
		re   *regexp.Regexp
	}{
		{"a raw color (use a --dz-* token)", regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(rgb|rgba|hsl|hsla|color-mix)\(|:\s*(white|black)\s*[;}]`)},
		{"a rounded corner (radius-0 is the only radius)", regexp.MustCompile(`border-radius:\s*[^v\s]`)},
		{"a circle", regexp.MustCompile(`50%`)},
		{"a soft shadow, blur or glow", regexp.MustCompile(`box-shadow|blur\(|text-shadow`)},
	} {
		if m := c.re.FindString(own); m != "" {
			t.Errorf("the webbs layer has %s: %q", c.what, m)
		}
	}
}
