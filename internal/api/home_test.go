// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// homeService is a Service over examples/home in the two-file layout (R-CFG-58), on a fake runner.
func homeService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"node.yml", "dmzd.yml"} {
		b, err := os.ReadFile(filepath.Join("../../examples/home", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	run := &apply.FakeRunner{}
	run.On(`^systemctl is-enabled `, apply.Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active `, apply.Result{Stdout: "inactive\n", Code: 3})
	run.On(`^nft list table inet dmz`, apply.Result{Code: 1})
	run.On(`^ip -d -j link show`, apply.Result{Stdout: "[]"})
	run.On(`^ip -j link show`, apply.Result{Stdout: `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01"},{"ifname":"home","address":"aa:bb:cc:dd:ee:02"},` +
		`{"ifname":"guest","address":"aa:bb:cc:dd:ee:03"},{"ifname":"iot","address":"aa:bb:cc:dd:ee:04"}]`})
	run.On(`^wg (genkey|pubkey)`, apply.Result{Stdout: "K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA=\n"})
	opt := apply.DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	mgr := apply.NewManager(opt, apply.NewMemFS(), run, apply.RealClock{}, "test", nil)
	return &Service{Mgr: mgr, ConfigPath: filepath.Join(dir, "dmzd.yml"), Root: dir, Version: "test"}, dir
}

func homeView(t *testing.T, s *Service) HomeView {
	t.Helper()
	var v HomeView
	code, body := callRaw(t, Handler(s), "GET", HomePath, "")
	if code != 200 {
		t.Fatalf("GET %s: %d %s", HomePath, code, body)
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func callRaw(t *testing.T, h interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
}, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// R-API-26: the home pages read each section as JSON and change one section of the document at a time, keeping every other line and the comments of the
// entries they did not change; the result is validated and planned, and the confirm saves it to dmzd.yml without touching node.yml.
func TestHome_RAPI26_SectionsEditedInPlace(t *testing.T) {
	s, dir := homeService(t)
	h := Handler(s)
	v := homeView(t, s)
	if len(v.Networks) != 3 || v.Networks[0].Name != "home" || v.Networks[2].Address != "192.168.30.1/24" {
		t.Fatalf("networks %+v", v.Networks)
	}
	var fwd []map[string]any
	if err := json.Unmarshal(v.Sections["firewall.port_forwards"], &fwd); err != nil || len(fwd) != 2 || fwd[0]["to"] != "192.168.10.20" {
		t.Fatalf("port forwards %s (%v)", v.Sections["firewall.port_forwards"], err)
	}
	if string(v.Sections["lan[iot].dhcp"]) == "null" || string(v.Sections["firewall.zones"]) == "null" {
		t.Fatalf("sections %v", v.Sections)
	}

	plan := func(base, sections string) (int, map[string]any) {
		code, out := call(t, h, "POST", HomePlanPath, `{"base":"`+base+`","sections":`+sections+`}`)
		return code, out
	}
	// a third forward and the second one gone: the first keeps its comment, the new one is in the examples' flow style
	code, out := plan(v.Base, `{"firewall.port_forwards":[{"proto":"tcp","port":443,"to":"192.168.10.20","to_port":443},`+
		`{"proto":"tcp","port":8080,"to":"192.168.10.21","to_port":80}]}`)
	if code != 200 {
		t.Fatalf("plan: %d %v", code, out)
	}
	doc, _ := out["document"].(string)
	for _, want := range []string{
		"{proto: tcp, port: 443, to: 192.168.10.20, to_port: 443} # the NAS's web server",
		"{proto: tcp, port: 8080, to: 192.168.10.21, to_port: 80}",
		"# networks not listed here cannot reach each other",
		"- {hostname: nas, mac: \"aa:bb:cc:00:10:20\", ip: 192.168.10.20}",
		"dns: [9.9.9.9, 149.112.112.112] # for the box itself",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("document lacks %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "25565") {
		t.Errorf("the removed forward is still there:\n%s", doc)
	}
	cp, _ := out["plan"].(map[string]any)
	if cp == nil || cp["hash"] == "" {
		t.Fatalf("no plan: %v", out)
	}

	// refused: a stale base, a section that is not offered (the WAN is offered since R-API-29), an invalid value, a protected key below admin
	if code, _ := plan("0000", `{"firewall.port_forwards":null}`); code != 409 {
		t.Errorf("stale base: %d", code)
	}
	for _, id := range []string{"ha.vrid", "lan[home].address", "firewall.lan_to_local", "lan[nosuch].dhcp"} {
		if code, out := plan(v.Base, `{"`+id+`":{}}`); code != 400 {
			t.Errorf("%s: %d %v", id, code, out)
		}
	}
	if code, out := plan(v.Base, `{"firewall.port_forwards":[{"proto":"tcp","port":"many","to":"192.168.10.20"}]}`); code != 422 || out["errors"] == nil {
		t.Errorf("invalid: %d %v", code, out)
	}
	ctx := context.WithValue(context.Background(), scopeKey{}, "apply")
	_, _, err := s.HomePlan(ctx, HomePlanRequest{Base: v.Base, Sections: map[string]json.RawMessage{
		"ddns": json.RawMessage(`{"enabled":true,"names":[{"provider":"cloudflare","name":"home.example.net","secret_file":"/etc/dmz/ddns/other"}]}`)}})
	if _, ok := err.(*ScopeError); !ok {
		t.Errorf("a *_file change with the apply scope: %v", err)
	}
	if needScope("POST", HomePlanPath) != "plan" || needScope("GET", HomePath) != "read" {
		t.Errorf("scopes: %s %s", needScope("POST", HomePlanPath), needScope("GET", HomePath))
	}

	// a reservation added to iot, applied and confirmed: dmzd.yml has it with the comments kept, node.yml is the same file
	iot := string(v.Sections["lan[iot].dhcp"]) // the page sends its keys in order; a Go map would sort them
	iot = strings.Replace(iot, `]}`, `,{"hostname":"plug","mac":"aa:bb:cc:00:30:12","ip":"192.168.30.12"}]}`, 1)
	code, out = plan(v.Base, `{"lan[iot].dhcp":`+iot+`}`)
	if code != 200 {
		t.Fatalf("plan: %d %v", code, out)
	}
	node0, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
	req, _ := json.Marshal(ApplyRequest{Document: out["document"].(string), Hash: out["plan"].(map[string]any)["hash"].(string), Save: true})
	if code, out := call(t, h, "POST", "/v1/apply", string(req)); code != 200 {
		t.Fatalf("apply: %d %v", code, out)
	} else if code, out := call(t, h, "POST", "/v1/confirm", `{"id":"`+out["pending"].(map[string]any)["id"].(string)+`"}`); code != 200 {
		t.Fatalf("confirm: %d %v", code, out)
	}
	node1, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
	shared, _ := os.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if string(node0) != string(node1) {
		t.Errorf("node.yml changed:\n%s", node1)
	}
	for _, want := range []string{"{hostname: plug, mac: \"aa:bb:cc:00:30:12\", ip: 192.168.30.12}", "lease_time: 3600 # visitors come and go", "# a game server on the desktop"} {
		if !strings.Contains(string(shared), want) {
			t.Errorf("dmzd.yml lacks %q:\n%s", want, shared)
		}
	}
	if v2 := homeView(t, s); v2.Base == v.Base {
		t.Error("the base did not change after the confirm")
	}
}

// R-API-26: a string that dmzd's reader (YAML 1.1) would take plain as another type is written quoted, and the section reads back as the same data.
func TestHome_RAPI26_StringsStayStrings(t *testing.T) {
	doc := []byte("dns:\n  overrides:\n    hosts:\n      - {name: a.home.arpa, address: 192.168.10.5}\n")
	out, err := HomeSplice(doc, map[string]json.RawMessage{"dns.overrides": json.RawMessage(`{"hosts":[{"name":"on","address":"0755"},{"name":"a.home.arpa","address":"192.168.10.5"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	v, err := config.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	got := valueAt(v, []string{"dns", "overrides", "hosts"})
	l, _ := got.([]any)
	if len(l) != 2 {
		t.Fatalf("hosts %v in\n%s", got, out)
	}
	m := l[0].(*config.Map)
	name, _ := m.Get("name")
	addr, _ := m.Get("address")
	if name != "on" || addr != "0755" {
		b.WriteString(string(out))
		t.Errorf("name %#v address %#v:\n%s", name, addr, b.String())
	}
}
