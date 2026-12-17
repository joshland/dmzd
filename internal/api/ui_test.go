// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"io/fs"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// TestUI_RAPI35_DesignSystemAndBento: the page loads the dmzd design system (tokens, then its components, then the page's layer), every sheet is served
// under the page's CSP, the layer stays square, flat and on the design's tokens, the navigation is the top rail and the Overview is a bento whose layout
// follows the width of its container.
func TestUI_RAPI35_DesignSystemAndBento(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page, layer, ds, tokens, js := read("index.html"), read("style.css"), read("dmzd-ui.css"), read("tokens.css"), read("app.js")

	// the sheets, in order: tokens, the design system's components, the page's layer
	i, j, k := strings.Index(page, `href="tokens.css"`), strings.Index(page, `href="dmzd-ui.css"`), strings.Index(page, `href="style.css"`)
	if i < 0 || j < 0 || k < 0 || !(i < j && j < k) {
		t.Errorf("the page must link tokens.css, dmzd-ui.css and style.css in that order: %d %d %d", i, j, k)
	}
	h, _, _ := authChain(t)
	for _, p := range []string{"/ui/tokens.css", "/ui/dmzd-ui.css", "/ui/style.css"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/css") {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// the fonts: bundled, served from the box, allowed by the CSP and named by the tokens
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/", nil))
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") {
		t.Errorf("the CSP does not allow the bundled fonts: %q", csp)
	}
	for _, f := range []string{"saira-latin-500-normal", "barlow-latin-400-normal", "barlow-latin-700-normal", "jetbrains-mono-latin-400-normal"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/fonts/"+f+".woff2", nil))
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "wOF2") {
			t.Errorf("font %s: %d", f, rec.Code)
		}
		if !strings.Contains(tokens, `url("fonts/`+f+`.woff2")`) {
			t.Errorf("tokens.css has no @font-face for %s", f)
		}
	}
	for _, lic := range []string{"OFL-saira.txt", "OFL-barlow.txt", "OFL-jetbrains-mono.txt"} {
		if _, err := fs.Stat(UI(), "fonts/"+lic); err != nil {
			t.Errorf("the font licence %s is not shipped: %v", lic, err)
		}
	}

	// the tokens: both themes, and Night for a browser that prefers dark
	for _, want := range []string{"--dz-paper: #d3ebee", `[data-theme="night"]`, "prefers-color-scheme: dark", "--dz-signal: #f8f82c"} {
		if !strings.Contains(tokens, want) {
			t.Errorf("tokens.css lacks %q", want)
		}
	}
	// the design system's components carry the bento: a container the layout queries, the rail, the tiles
	for _, want := range []string{"container: app / inline-size", "@container app (max-width: 999px)", "@container app (max-width: 639px)", ".dz-rail", ".dz-bento", ".dz-tile", ".dz-cells", ".dz-status"} {
		if !strings.Contains(ds, want) {
			t.Errorf("dmzd-ui.css lacks %q", want)
		}
	}

	// the layer: square, flat, the design's colors only (the QR code's two fixed colors are the one exception)
	for _, line := range strings.Split(layer, "\n") {
		if m := regexp.MustCompile(`border-radius:\s*([^;]+);`).FindStringSubmatch(line); m != nil && strings.TrimSpace(m[1]) != "0" {
			t.Errorf("style.css rounds a corner: %s", line)
		}
		if m := regexp.MustCompile(`box-shadow:\s*([^;]+);`).FindStringSubmatch(line); m != nil && strings.TrimSpace(m[1]) != "var(--shadow-overlay)" {
			t.Errorf("style.css casts a soft shadow: %s", line)
		}
		if strings.Contains(line, "gradient(") {
			t.Errorf("style.css paints a gradient: %s", line)
		}
		if regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`).MatchString(line) && !strings.HasPrefix(line, "svg.qr") {
			t.Errorf("style.css names a raw color outside the design's tokens: %s", line)
		}
	}

	// the navigation is the top rail; the Overview is a bento with the status block first and real tiles
	if !strings.Contains(page, `class="dz-app"`) || !strings.Contains(page, `class="dz-rail"`) || !strings.Contains(page, `id="tabs" class="dz-rail__tabs"`) {
		t.Errorf("the page must be a dz-app with the dz-rail top rail")
	}
	ov := page[strings.Index(page, `id="tab-overview"`):]
	ov = ov[:strings.Index(ov, `id="tab-forwards"`)]
	if !strings.Contains(ov, `class="dz-bento"`) {
		t.Fatalf("the Overview is not a bento")
	}
	last := -1
	for _, tile := range []string{"status", "node", "scans", "inet", "act", "devs", "box", "svc", "traf", "ticket"} {
		at := strings.Index(ov, `data-tile="`+tile+`"`)
		if at < 0 {
			t.Errorf("the Overview has no %s tile", tile)
			continue
		}
		if at < last {
			t.Errorf("the %s tile is out of reading order", tile)
		}
		last = at
	}
	if strings.Count(ov, `class="dz-status"`) != 1 {
		t.Errorf("the Overview must have exactly one status block")
	}
	// the script styles through classes and the CSS object model, never a style attribute (the CSP has no unsafe-inline)
	if strings.Contains(js, `setAttribute("style"`) || regexp.MustCompile(`\{\s*style:`).MatchString(js) {
		t.Errorf("app.js sets a style attribute")
	}
	// the yellow band and the status block follow the pending apply
	for _, want := range []string{`classList.toggle("dz-app--band"`, `"dz-status" + (kind ? " dz-status--" + kind : "")`, `setAttribute("aria-current", "page")`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}
