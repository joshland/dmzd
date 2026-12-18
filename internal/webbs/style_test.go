// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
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

// R-WEB-17: webbs and the API's page carry the same design files byte for byte, and the design's bundled fonts are served from this origin (the
// CSP's font-src 'self'), a .woff2 by its plain name and nothing else.
func TestStyle_RWEB17_SameDesignAndFontsAsTheAPIPage(t *testing.T) {
	for _, n := range []string{"tokens.css", "dmzd-ui.css"} {
		ours, err := os.ReadFile("ui/" + n)
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := fs.ReadFile(api.UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours, theirs) {
			t.Errorf("internal/webbs/ui/%s differs from internal/api/ui/%s: copy the design files together", n, n)
		}
	}
	f := newFlow(t, 3)
	if csp := f.do(http.MethodGet, "/login", nil, nil).Header().Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") {
		t.Errorf("CSP %q does not allow the bundled fonts", csp)
	}
	for _, m := range regexp.MustCompile(`url\("fonts/([a-z0-9-]+\.woff2)"\)`).FindAllStringSubmatch(tokensCSS, -1) {
		rec := f.do(http.MethodGet, "/fonts/"+m[1], nil, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "font/woff2" || rec.Body.Len() < 1000 {
			t.Errorf("/fonts/%s: %d %q, %d bytes", m[1], rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}
	for _, bad := range []string{"/fonts/OFL-saira.txt", "/fonts/..%2fapp.js", "/fonts/x.woff2"} {
		if rec := f.do(http.MethodGet, bad, nil, nil); rec.Code == http.StatusOK {
			t.Errorf("%s: %d, want refused", bad, rec.Code)
		}
	}
}
