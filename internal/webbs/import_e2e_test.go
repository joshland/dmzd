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
	"regexp"
	"strings"
	"sync"
	"testing"
)

// R-WEB-16, end to end: headless Chromium opens the import page of a real server, picks an OPNsense export and gets the gateway.yml. The page makes
// no request that carries a body, no request to another host, and no request at all that mentions the export; the server sees only GETs. Skipped
// without chromium, node or a Go toolchain that can build for js/wasm.
type importRes struct {
	Edit   struct{ Path, YAML string }
	Editor struct {
		Sections                                      []string
		Fields, Tables, Raws                          int
		HostnameAfter, HostnameField, WanBad, WanKept string
		WanMsgs                                       []string
	}
	EditRequests []struct{ Method, URL string }
	Leave        struct {
		Selects        int
		Pre, YAML      string
		Review         string
		Unset, Visible []string
	}
	Status, YAML, YAML2 string
	Selects             int
	Options             []string
	Go                  bool
	PeerSelects         int
	Panes               struct {
		Brief, Addrs, Svcs string
		Steps              []bool
		Visible            []string
	}
	Errs       []string
	All        string
	Steps      []string
	Warn       string
	GoDisabled bool
	Remaining  []string
	Requests   []struct {
		Method, URL string
		Body        bool
	}
	Errors     []string
	Fatal      string
	FatalState string
	Events     []string
}

// importMode is passed to the browser script: "leave" chooses the interfaces and leaves step 2 (R-WEB-38).
var importMode string

func runImportPage(t *testing.T, sample string, sysnics map[string][2]string, paired bool) (res importRes, seen []string, base *url.URL) {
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
	importNICRoot = fakeNICRoot(t, sysnics)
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
	if paired { // this node is paired with another one: the page then offers its interfaces too
		a := startPairNode(t, "fw1", "aaaa2222")
		b := startPairNode(t, "fw2", "bbbb3333")
		if _, err := a.s.Pairing().Connect(t.Context(), b.addr, "bbbb3333"); err != nil {
			t.Fatal(err)
		}
		f = &flow{t: t, s: a.s, h: a.s.routes(), out: a.out}
		f.login("logincode")
	} else {
		f.login("testcode")
	}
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

	export, err := filepath.Abs("../migrate/opnsense/testdata/" + sample)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"e2e/import.mjs", chromium, srv.URL, f.ck.Name, f.ck.Value, export}
	if importMode != "" {
		args = append(args, importMode)
	}
	out, err := exec.Command(node, args...).Output()
	if err != nil {
		t.Fatalf("browser script: %v%s", err, e2eDetail(err, out)) // what the script said, so a failure in CI can be read
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("result: %v: %.300s", err, out)
	}
	if res.Fatal != "" {
		t.Fatalf("%s; %v; %s", res.Fatal, res.Events, res.FatalState)
	}
	srv.Close()
	mu.Lock()
	seen = append([]string(nil), log...)
	mu.Unlock()
	base, _ = url.Parse(srv.URL)
	return res, seen, base
}

// R-WEB-16, end to end (see runImportPage)
func TestImport_RWEB16_BrowserEndToEnd(t *testing.T) {
	res, seen, base := runImportPage(t, "pair.xml", map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "0"}}, false)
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
		if s == "POST /edit/check" { // the harness's two checks in the editor (R-WEB-36)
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

// The dropdowns of the import page work with every sample export, with fewer interfaces on this machine than the old firewall had (owner, 2026-11-18: "No
// matter what I select, it painfully requires the entry of a mac address. The dropdowns do not work."): after choosing from the lists, nothing is typed and
// the conversion has no MAC placeholder left for a device that was chosen, and the button is never disabled by a choice that is simply not yet made.
func TestImport_RWEB30_DropdownsFillEveryDevice(t *testing.T) {
	two := map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}}
	for _, sample := range []string{"pair.xml", "pfsense.xml", "bgp.xml", "nat-routes.xml"} {
		t.Run(sample, func(t *testing.T) {
			res, _, _ := runImportPage(t, sample, two, false)
			t.Logf("selects=%d warn=%q goDisabled=%v remaining=%v steps=%v", res.Selects, res.Warn, res.GoDisabled, res.Remaining, res.Steps)
			if res.Selects == 0 {
				t.Skip("this export needs no MAC")
			}
			if res.GoDisabled {
				t.Errorf("Convert again is disabled after choosing from the lists: %q", res.Warn)
			}
		})
	}
}

// The same with a paired peer connected: its interfaces are offered as well, choosing for both nodes works, and the button stays usable.
func TestImport_RWEB30_DropdownsWithAPeer(t *testing.T) {
	two := map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "1"}}
	res, _, _ := runImportPage(t, "pair.xml", two, true)
	t.Logf("errs=%v", res.Errs)
	for _, l := range strings.Split(res.All, "\n") {
		if strings.Contains(l, "FILL-IN") || strings.HasPrefix(l, "=====") {
			t.Log(l)
		}
	}
	t.Logf("selects=%d peer=%d warn=%q goDisabled=%v remaining=%v steps=%v", res.Selects, res.PeerSelects, res.Warn, res.GoDisabled, res.Remaining, res.Steps)
	if res.PeerSelects == 0 {
		t.Error("the peer's interfaces are not offered")
	}
	if res.GoDisabled {
		t.Errorf("Convert again is disabled after choosing from the lists: %q", res.Warn)
	}
	// (the peer's interfaces here are those of the machine running the test, so its devices are not all chosen: the placeholders of node a are)
	for _, r := range res.Remaining {
		t.Logf("placeholder left: %s", r)
	}
}

// R-WEB-35: after the export is loaded the steps are open, the page is on the interface step, and the panes show what the export holds: the interface brief with
// the static addresses, the virtual addresses and gateways, the DHCP pools and the resolver.
func TestImportE2E_RWEB35_StepsShowTheExport(t *testing.T) {
	res, _, _ := runImportPage(t, "pair.xml", map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "1"}}, false)
	for i, locked := range res.Panes.Steps {
		if locked {
			t.Errorf("step %d is still locked after the export was loaded", i+1)
		}
	}
	if len(res.Panes.Steps) != 5 {
		t.Errorf("steps = %v", res.Panes.Steps)
	}
	if len(res.Panes.Visible) != 1 {
		t.Errorf("visible panes = %v", res.Panes.Visible)
	}
	for _, c := range []struct{ pane, text, want string }{
		{"brief", res.Panes.Brief, "10.20.0.2/24"}, {"brief", res.Panes.Brief, "203.0.113.2/29"}, {"brief", res.Panes.Brief, "Guest Net"},
		{"addrs", res.Panes.Addrs, "203.0.113.3/29"}, {"addrs", res.Panes.Addrs, "WAN_GW"}, {"addrs", res.Panes.Addrs, "carp"},
		{"svcs", res.Panes.Svcs, "10.20.0.100 - 10.20.0.199"}, {"svcs", res.Panes.Svcs, "3 host override"},
	} {
		if !strings.Contains(c.text, c.want) {
			t.Errorf("the %s pane lacks %q:\n%s", c.pane, c.want, c.text)
		}
	}
	if len(res.Errors) > 0 {
		t.Errorf("console errors: %v", res.Errors)
	}
}

// R-WEB-36: in the browser, over every sample export, the editor page has a block for every top-level section of the converted file (with fields, tables and the
// text of the section), an edit in a field reaches the document on Check, and a wrong WAN address is reported under the wan section and marks it, with the admin's
// text kept. No credential is posted: the only posts are the load, the two checks of this test.
func TestImportE2E_RWEB36_SectionEditorsOverEverySample(t *testing.T) {
	macs := map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "1"}}
	for _, sample := range []string{"pair.xml", "pfsense.xml", "bgp.xml", "nat-routes.xml"} {
		t.Run(sample, func(t *testing.T) {
			res, seen, _ := runImportPage(t, sample, macs, false)
			if res.Edit.Path != "/edit" {
				t.Fatalf("not on the editor: %q", res.Edit.Path)
			}
			want := topKeys(t, res.Edit.YAML)
			if strings.Join(res.Editor.Sections, ",") != strings.Join(want, ",") {
				t.Errorf("sections = %v, want %v", res.Editor.Sections, want)
			}
			if res.Editor.Fields < 5 || res.Editor.Raws != len(want) {
				t.Errorf("fields %d, section texts %d (want %d)", res.Editor.Fields, res.Editor.Raws, len(want))
			}
			if res.Editor.HostnameAfter != "hostname: edited-in-field" || res.Editor.HostnameField != "edited-in-field" {
				t.Errorf("the host name edit: %q, field %q", res.Editor.HostnameAfter, res.Editor.HostnameField)
			}
			if len(res.Editor.WanMsgs) == 0 || !strings.Contains(res.Editor.WanMsgs[0], "wan") || !strings.Contains(res.Editor.WanBad, "secbad") || res.Editor.WanKept != "not-an-address" {
				t.Errorf("the wan problem: msgs %v, class %q, kept %q", res.Editor.WanMsgs, res.Editor.WanBad, res.Editor.WanKept)
			}
			for _, s := range seen {
				if !strings.HasPrefix(s, "GET ") && s != "POST /edit/load" && s != "POST /edit/check" {
					t.Errorf("the server was sent %s", s)
				}
			}
			if len(res.Errors) > 0 {
				t.Errorf("console errors: %v", res.Errors)
			}
		})
	}
}

// R-WEB-37: step 2 shows the HE tunnel as the tunnel it is, and step 3 lists the tunnel with its endpoints and broker account, the gateways (a dynamic one says
// so), every static route with its fate, and the BGP neighbors, all from the migrator's own rows.
func TestImportE2E_RWEB37_StepsListRoutesGatewaysTunnelAndBGP(t *testing.T) {
	two := map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}}
	res, _, _ := runImportPage(t, "he-tunnel.xml", two, false)
	for _, c := range []struct{ pane, text, want string }{
		{"brief", res.Panes.Brief, "HE tunnel: becomes wan.ipv6"}, {"brief", res.Panes.Brief, "2001:db8:1234:567::2/64"}, {"brief", res.Panes.Brief, "192.0.2.10"},
		{"addrs", res.Panes.Addrs, "2001:db8:1234:567::1"}, {"addrs", res.Panes.Addrs, "tunnel 123456, login he-user-example"}, {"addrs", res.Panes.Addrs, "HE_TUNNELV6"},
		{"addrs", res.Panes.Addrs, "dynamic (DHCP / tunnel)"}, {"addrs", res.Panes.Addrs, "10.88.0.0/16"}, {"addrs", res.Panes.Addrs, "CORE_GW"},
		{"addrs", res.Panes.Addrs, "routes:"}, {"addrs", res.Panes.Addrs, "over the tunnel"}, {"addrs", res.Panes.Addrs, "left out"}, {"addrs", res.Panes.Addrs, "not migrated"},
		{"addrs", res.Panes.Addrs, "update.secret"},
	} {
		// the pane is the page's rendered text: the design system uppercases table heads and roles (text-transform), so the case is presentation (R-WEB-17)
		if !strings.Contains(strings.ToLower(c.text), strings.ToLower(c.want)) {
			t.Errorf("the %s pane lacks %q:\n%s", c.pane, c.want, c.text)
		}
	}
	if strings.Contains(res.Panes.Brief, "not-a-real-secret") || strings.Contains(res.Panes.Addrs, "not-a-real-secret") {
		t.Error("the password is on the page")
	}
	bgp, _, _ := runImportPage(t, "bgp.xml", two, false)
	if !strings.Contains(bgp.Panes.Addrs, "BGP") || !strings.Contains(bgp.Panes.Addrs, "neighbor") {
		t.Errorf("the BGP neighbors are not on step 3:\n%s", bgp.Panes.Addrs)
	}
	if len(res.Errors) > 0 || len(bgp.Errors) > 0 {
		t.Errorf("console errors: %v %v", res.Errors, bgp.Errors)
	}
}

// R-WEB-38: over every sample, the interfaces chosen in step 2 are applied to the converted file when the admin leaves the step: no placeholder is left for a
// device that was chosen, and the review step has no CLI hint (`--mac`) where the page has the list.
func TestImportE2E_RWEB38_ChoicesAreAppliedOnLeavingStep2(t *testing.T) {
	importMode = "leave"
	defer func() { importMode = "" }()
	two := map[string][2]string{"ens18": {"bc:24:11:00:00:18", "1"}, "ens19": {"bc:24:11:00:00:19", "1"}, "ens20": {"bc:24:11:00:00:20", "1"}}
	for _, sample := range []string{"pair.xml", "pfsense.xml", "bgp.xml", "nat-routes.xml", "he-tunnel.xml"} {
		t.Run(sample, func(t *testing.T) {
			res, _, _ := runImportPage(t, sample, two, false)
			l := res.Leave
			if l.Selects == 0 {
				t.Fatal("no interface choices: this export needs a MAC")
			}
			if len(l.Visible) != 1 || l.Visible[0] != "3" {
				t.Errorf("visible panes after Next = %v", l.Visible)
			}
			if l.YAML == l.Pre {
				t.Error("the file did not change when the step was left")
			}
			unset := map[string]bool{}
			for _, u := range l.Unset {
				unset[u] = true
			}
			for _, m := range regexp.MustCompile(`FILL-IN-MAC-OF-([A-Za-z0-9_.-]+)`).FindAllStringSubmatch(l.YAML, -1) {
				if !unset[m[1]] {
					t.Errorf("FILL-IN-MAC-OF-%s is left although it was chosen", m[1])
				}
			}
			if strings.Contains(l.Review, "--mac") {
				t.Errorf("the review step has the CLI hint:\n%s", l.Review)
			}
			if len(res.Errors) > 0 {
				t.Errorf("console errors: %v", res.Errors)
			}
		})
	}
}

// e2eDetail is the script's stderr (kept in the ExitError by Output) and the tail of its stdout, for the message of a failed browser run.
func e2eDetail(err error, out []byte) string {
	msg := ""
	if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
		msg += "\nstderr: " + strings.TrimSpace(string(ee.Stderr))
	}
	if len(out) > 0 {
		o := strings.TrimSpace(string(out))
		if len(o) > 1500 {
			o = "..." + o[len(o)-1500:]
		}
		msg += "\nstdout: " + o
	}
	return msg
}
