// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// R-WEB-16, end to end: headless Chromium opens the import page of a real server, picks an OPNsense export and gets the gateway.yml. The page makes
// no request that carries a body, no request to another host, and no request at all that mentions the export; the server sees only GETs. Skipped
// without chromium, node or a Go toolchain that can build for js/wasm.
func TestImport_RWEB16_BrowserEndToEnd(t *testing.T) {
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
	// the assets directory: the committed script and a module built now
	dir := t.TempDir()
	assets := filepath.Join(dir, "assets")
	if err := os.MkdirAll(assets, 0o755); err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("assets/migrate.js")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "migrate.js"), js, 0o644); err != nil {
		t.Fatal(err)
	}
	macsJS, err := os.ReadFile("assets/macs.js")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "macs.js"), macsJS, 0o644); err != nil {
		t.Fatal(err)
	}
	oldNIC := importNICRoot
	importNICRoot = fakeNICRoot(t, map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "0"}})
	defer func() { importNICRoot = oldNIC }()
	build := exec.Command("go", "build", "-ldflags=-s -w", "-o", filepath.Join(assets, "migrate.wasm"), "../../cmd/dmzd-migrate-wasm")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build for js/wasm: %v\n%s", err, b)
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	shim, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "wasm_exec.js"), shim, 0o644); err != nil {
		t.Fatal(err)
	}
	old := assetFS
	assetFS = os.DirFS(dir)
	defer func() { assetFS = old }()

	f := newFlow(t, 3)
	f.login("testcode")
	var mu sync.Mutex
	var log []string // what the server was asked, method and path (written by the server's goroutines, read by the test)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		log = append(log, r.Method+" "+r.URL.Path)
		mu.Unlock()
		// this test server speaks plain http; the real one is https, and the page's origin check wants the https origin of the host (R-WEB-3)
		if o := r.Header.Get("Origin"); strings.HasPrefix(o, "http://") {
			r.Header.Set("Origin", "https://"+strings.TrimPrefix(o, "http://"))
		}
		f.h.ServeHTTP(w, r)
	}))
	defer srv.Close()

	export, err := filepath.Abs("../migrate/opnsense/testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, "e2e/import.mjs", chromium, srv.URL, f.ck.Name, f.ck.Value, export).Output()
	if err != nil {
		t.Fatalf("browser script: %v", err)
	}
	var res struct {
		Edit                struct{ Path, YAML string }
		EditRequests        []struct{ Method, URL string }
		Status, YAML, YAML2 string
		Selects             int
		Options             []string
		Go                  bool
		Requests            []struct {
			Method, URL string
			Body        bool
		}
		Errors []string
		Fatal  string
		Events []string
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("result: %v: %.300s", err, out)
	}
	if res.Fatal != "" {
		t.Fatalf("%s; %v", res.Fatal, res.Events)
	}
	if !strings.Contains(res.Status, "mapped") || !strings.Contains(res.Status, "Nothing left this computer") {
		t.Errorf("status = %q", res.Status)
	}
	if !strings.Contains(res.YAML, "schema_version: 2") {
		t.Errorf("no gateway.yml in the page: %.200s", res.YAML)
	}
	// R-WEB-30: this machine's interfaces are offered for the MAC placeholders (ix0, ix1, ha0 in this export), and choosing them fills the MACs in
	if res.Selects < 3 || len(res.Options) != 4 || !strings.Contains(res.Options[1], "ens18") || !strings.Contains(res.Options[1], "bc:24:11:00:00:18") || !strings.Contains(res.Options[3], "no link") {
		t.Errorf("selects = %d, options = %q", res.Selects, res.Options)
	}
	if !res.Go {
		t.Error("Convert again is disabled with nothing wrong chosen")
	}
	if strings.Contains(res.YAML2, "FILL-IN-MAC-OF-ix0") || !strings.Contains(res.YAML2, "bc:24:11:00:00:18") || !strings.Contains(res.YAML2, "bc:24:11:00:00:19") {
		t.Errorf("the chosen MACs are not in the second conversion:\n%.600s", res.YAML2)
	}
	if len(res.Errors) > 0 {
		t.Errorf("console errors (a CSP refusal shows here): %v", res.Errors)
	}
	srv.Close() // no request is in flight any more: the log can be read
	mu.Lock()
	seen := append([]string(nil), log...)
	mu.Unlock()
	base, _ := url.Parse(srv.URL)
	for _, r := range res.Requests {
		u, _ := url.Parse(r.URL)
		if r.Method != "GET" || r.Body || u.Host != base.Host {
			t.Errorf("the page made %s %s (body %v)", r.Method, r.URL, r.Body)
		}
	}
	// R-WEB-32: the one post is the admin's click on "Review and edit in webbs", to /edit/load, and it brings the converted file to the editor
	posts := 0
	for _, s := range seen {
		if s == "POST /edit/load" {
			posts++
			continue
		}
		if !strings.HasPrefix(s, "GET ") {
			t.Errorf("the server was sent %s", s)
		}
		if strings.Contains(s, "pair") || strings.Contains(s, "xml") {
			t.Errorf("the server was asked for something named after the export: %s", s)
		}
	}
	if posts != 1 || res.Edit.Path != "/edit" || !strings.Contains(res.Edit.YAML, "schema_version: 2") {
		t.Errorf("the hand-off to the editor: %d posts, landed on %q with %.80q", posts, res.Edit.Path, res.Edit.YAML)
	}
	got := strings.Join(seen, "\n")
	for _, want := range []string{"GET /import", "GET /import/nics", "GET /assets/migrate.wasm", "GET /assets/migrate.js", "GET /assets/macs.js", "GET /assets/wasm_exec.js"} {
		if !strings.Contains(got, want) {
			t.Errorf("the server never saw %s: %v", want, seen)
		}
	}
}
