// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// R-WEB-16: scripts and the WebAssembly module come from this origin only, and nothing wider than that.
func TestImport_RWEB16_CSP(t *testing.T) {
	f := newFlow(t, 3)
	csp := f.do(http.MethodGet, "/login", nil, nil).Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "connect-src 'self'", "form-action 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	for _, bad := range []string{"'unsafe-inline'", "'unsafe-eval'", "https:", "http:", "*", "data:", "blob:"} {
		if strings.Contains(csp, bad) {
			t.Errorf("CSP %q contains %q", csp, bad)
		}
	}
}

// R-WEB-16: the server never takes the export. There is no upload endpoint, the import page has no form, and the script makes one request only:
// the GET of its own module.
func TestImport_RWEB16_NoUpload(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	for _, p := range []string{"/import", "/migrate", "/upload", "/assets/migrate.js", "/assets/migrate.wasm"} {
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
			if rec := f.do(m, p, nil, nil); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d: the server takes a body here", m, p, rec.Code)
			}
		}
	}
	page := f.do(http.MethodGet, "/import", nil, nil).Body.String()
	if strings.Contains(page, "<form") || strings.Contains(page, "method=\"post\"") {
		t.Error("the import page has a form: the export could be submitted")
	}
	if !strings.Contains(page, `type="file"`) {
		// no module in this build: the page says so and has no input either way
		if !strings.Contains(page, "no browser migrator") {
			t.Error("the import page has neither the file input nor the no-module notice")
		}
	}
	js, err := fs.ReadFile(assetFS, "assets/migrate.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	for _, bad := range []string{"XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "FormData", "importScripts", "postMessage", "method:", "POST", "localStorage", "sessionStorage", "indexedDB", "navigator."} {
		if strings.Contains(src, bad) {
			t.Errorf("migrate.js uses %s", bad)
		}
	}
	calls := regexp.MustCompile(`fetch\(([^)]*)\)`).FindAllStringSubmatch(src, -1)
	// R-WEB-30: the module, and the interfaces of this machine and its pair (a GET that carries nothing from the export)
	var got []string
	for _, c := range calls {
		got = append(got, c[1])
	}
	if len(calls) != 2 || got[0] != "'/assets/migrate.wasm'" || got[1] != "'/import/nics', { credentials: 'same-origin' }" {
		t.Errorf("migrate.js fetches %q, want the GET of '/assets/migrate.wasm' and of '/import/nics' only", got)
	}
}

// R-WEB-16: the page and the assets need the session; an unknown asset is a 404; a known one has its media type.
func TestImport_RWEB16_Assets(t *testing.T) {
	f := newFlow(t, 3)
	for _, p := range []string{"/import", "/assets/migrate.js"} {
		if rec := f.do(http.MethodGet, p, nil, nil); rec.Code != http.StatusSeeOther {
			t.Errorf("%s without a session = %d, want a redirect to /login", p, rec.Code)
		}
	}
	f.login("testcode")
	if rec := f.do(http.MethodGet, "/assets/other.js", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown asset = %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/assets/..%2fserver.go", nil, nil); rec.Code == http.StatusOK {
		t.Error("a path escaped the asset list")
	}
	rec := f.do(http.MethodGet, "/assets/migrate.js", nil, nil)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("migrate.js = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := f.do(http.MethodGet, "/", nil, nil); !strings.Contains(rec.Body.String(), `href="/import"`) {
		t.Error("the main form does not link to the import page")
	}
}
