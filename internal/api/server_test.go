// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func newService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yml")
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	run := &apply.FakeRunner{}
	run.On(`^systemctl is-enabled `, apply.Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active `, apply.Result{Stdout: "inactive\n", Code: 3})
	run.On(`^nft list table inet dmz`, apply.Result{Code: 1})
	run.On(`^ip -d -j link show`, apply.Result{Stdout: "[]"})
	run.On(`^ip -j link show`, apply.Result{Stdout: `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01"},{"ifname":"lan0","address":"aa:bb:cc:dd:ee:02"}]`})
	opt := apply.DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	mgr := apply.NewManager(opt, apply.NewMemFS(), run, apply.RealClock{}, "test", nil)
	return &Service{Mgr: mgr, ConfigPath: cfg, Version: "test"}, cfg
}

func call(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestVersionAndOpenAPI(t *testing.T) {
	s, _ := newService(t)
	h := Handler(s)
	if code, out := call(t, h, "GET", "/v1/version", ""); code != 200 || out["version"] != "test" {
		t.Errorf("version: %d %v", code, out)
	}
	code, out := call(t, h, "GET", "/v1/openapi.json", "")
	if code != 200 || out["openapi"] != "3.0.3" {
		t.Errorf("openapi: %d %v", code, out)
	}
	paths, _ := out["paths"].(map[string]any)
	for _, p := range []string{"/v1/plan", "/v1/apply", "/v1/confirm", "/v1/rollback", "/v1/status", "/v1/validate", "/v1/config"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("openapi lacks %s", p)
		}
	}
}

func TestValidate(t *testing.T) {
	s, _ := newService(t)
	h := Handler(s)
	if _, out := call(t, h, "POST", "/v1/validate", ""); out["valid"] != true {
		t.Errorf("the example on disk should be valid: %v", out)
	}
	code, out := call(t, h, "POST", "/v1/validate", "hostname: x\n")
	if code != 200 || out["valid"] != false || len(out["errors"].([]any)) == 0 {
		t.Errorf("an incomplete document should be invalid: %d %v", code, out)
	}
}

func TestPlanApplyConfirm(t *testing.T) {
	s, cfg := newService(t)
	h := Handler(s)
	code, plan := call(t, h, "POST", "/v1/plan", "")
	if code != 200 || plan["hash"] == "" || plan["hash"] == nil {
		t.Fatalf("plan: %d %v", code, plan)
	}
	hash := plan["hash"].(string)

	code, out := call(t, h, "POST", "/v1/apply", `{"hash":"stale"}`)
	if code != http.StatusConflict {
		t.Errorf("a stale hash must be refused with 409: %d %v", code, out)
	}
	code, out = call(t, h, "POST", "/v1/apply", `{"hash":"`+hash+`","window_minutes":1}`)
	if code != 200 || out["pending"] == nil {
		t.Fatalf("apply: %d %v", code, out)
	}
	id := out["pending"].(map[string]any)["id"].(string)
	if code, out = call(t, h, "POST", "/v1/apply", `{}`); code != http.StatusConflict {
		t.Errorf("a second apply while one waits must be 409: %d %v", code, out)
	}
	if _, st := call(t, h, "GET", "/v1/status", ""); st["pending"] == nil {
		t.Errorf("status shows no pending apply: %v", st)
	}
	if code, out = call(t, h, "POST", "/v1/confirm", `{"id":"`+id+`"}`); code != 200 {
		t.Errorf("confirm: %d %v", code, out)
	}
	if _, st := call(t, h, "GET", "/v1/status", ""); st["pending"] != nil {
		t.Errorf("a confirmed apply is still pending: %v", st)
	}
	if _, err := os.Stat(cfg); err != nil {
		t.Errorf("the document disappeared: %v", err)
	}
}

func TestInvalidDocumentIs422(t *testing.T) {
	s, _ := newService(t)
	code, out := call(t, Handler(s), "POST", "/v1/plan", "hostname: x\n")
	if code != http.StatusUnprocessableEntity || out["errors"] == nil {
		t.Errorf("want 422 with errors: %d %v", code, out)
	}
}

func TestSaveWritesOnConfirm(t *testing.T) {
	s, cfg := newService(t)
	h := Handler(s)
	b, _ := os.ReadFile(cfg)
	doc := strings.Replace(string(b), "hostname:", "hostname:", 1) + "\n# saved through the api\n"
	req, _ := json.Marshal(ApplyRequest{Document: doc, Save: true, WindowMinutes: 1})
	code, out := call(t, h, "POST", "/v1/apply", string(req))
	if code != 200 {
		t.Fatalf("apply: %d %v", code, out)
	}
	if got, _ := os.ReadFile(cfg); strings.Contains(string(got), "saved through the api") {
		t.Fatal("the document was saved before the confirm")
	}
	id := out["pending"].(map[string]any)["id"].(string)
	call(t, h, "POST", "/v1/confirm", `{"id":"`+id+`"}`)
	if got, _ := os.ReadFile(cfg); !strings.Contains(string(got), "saved through the api") {
		t.Error("the document was not saved at the confirm")
	}
}

func TestMetricsAndAlertsEndpoints(t *testing.T) {
	s, _ := newService(t)
	root := t.TempDir()
	run := &apply.FakeRunner{}
	run.On(`^systemctl is-active`, apply.Result{Stdout: "active\n"})
	s.Observe(run, root, "node-a")
	h := Handler(s)

	req := httptest.NewRequest("GET", "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{"dmz_up 1", `dmz_build_info{version="test"} 1`, "# TYPE dmz_link_present gauge", `dmz_link_present{iface="wan0"} 0`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q:\n%s", want, body)
		}
	}
	code, out := call(t, h, "GET", "/v1/alerts", "")
	if code != 200 || out["alerts"] == nil {
		t.Errorf("alerts: %d %v", code, out)
	}
	if code, _ := call(t, h, "POST", "/v1/alerts/ack", `{"ID":"AL-NONE","Subject":"x"}`); code != 404 {
		t.Errorf("acking an alert that is not firing is a 404: %d", code)
	}
}

// TestBodyLimit_RSEC35: a body over the limit is refused with 413 and the limit named, never cut and planned; one at the limit gets through.
func TestBodyLimit_RSEC35(t *testing.T) {
	s, _ := newService(t)
	chain := LimitBody(Handler(s))
	for _, c := range []struct {
		name string
		size int
		len  int64 // the declared length; -1 is unknown (chunked)
		want int
	}{
		{"over, declared", MaxRequestBody + 1, MaxRequestBody + 1, 413},
		{"over, unknown length", MaxRequestBody + 1, -1, 413},
		{"far over", 3 * MaxRequestBody, -1, 413},
		{"at the limit", MaxRequestBody, MaxRequestBody, 200},
	} {
		body := strings.Repeat(" ", c.size-2) + "{}"
		req := httptest.NewRequest("POST", "/v1/validate", strings.NewReader(body))
		req.ContentLength = c.len
		rec := httptest.NewRecorder()
		chain.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d", c.name, rec.Code)
		}
		if c.want == 413 && !strings.Contains(rec.Body.String(), strconv.Itoa(MaxRequestBody)) {
			t.Errorf("%s: the answer does not name the limit: %s", c.name, rec.Body)
		}
	}
	// the audit middleware reads at most the limit plus one byte and hands it on, so the handler chain still refuses it, and no unauthenticated body is buffered beyond that
	a := &Audit{Path: t.TempDir() + "/audit.log"}
	big := httptest.NewRequest("POST", "/v1/apply", strings.NewReader(strings.Repeat("x", MaxRequestBody+10)))
	rec := httptest.NewRecorder()
	a.Middleware("root", Handler(s)).ServeHTTP(rec, big)
	if rec.Code != 413 {
		t.Errorf("audited route: %d", rec.Code)
	}
}

// TestHarden_RSEC36: the API servers cut slow and idle clients and bound the headers.
func TestHarden_RSEC36(t *testing.T) {
	for name, srv := range map[string]*http.Server{"unix": Harden(&http.Server{}), "network": NetworkServer("127.0.0.1:0", tls.Certificate{}, &Tokens{}, &Audit{}, http.NotFoundHandler())} {
		if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 1<<20 {
			t.Errorf("%s: %v %v %v %d", name, srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
		}
		if srv.WriteTimeout != 0 {
			t.Errorf("%s: a WriteTimeout would cut a long apply", name)
		}
	}
}

// R-CLI-47: GET /v1/test runs the self-test in the daemon through the hook the selftest package sets; ?check selects, an unknown id is a 400, and a build
// without the hook says 501.
func TestSelfTest_RCLI47_Endpoint(t *testing.T) {
	s, _ := newService(t)
	h := Handler(s)
	old := SelfTestReport
	defer func() { SelfTestReport = old }()
	SelfTestReport = nil
	if code, _ := call(t, h, "GET", "/v1/test", ""); code != http.StatusNotImplemented {
		t.Errorf("no hook: %d", code)
	}
	var got []string
	SelfTestReport = func(root, configPath string, ids []string) (any, error) {
		got = ids
		if len(ids) == 1 && ids[0] == "nope" {
			return nil, fmt.Errorf("unknown check %q", ids[0])
		}
		return map[string]any{"exit": 0, "results": []any{}}, nil
	}
	if code, out := call(t, h, "GET", "/v1/test?check=config&check=nft", ""); code != 200 || out["exit"] != float64(0) || strings.Join(got, ",") != "config,nft" {
		t.Errorf("selected checks: %d %v %v", code, out, got)
	}
	if code, out := call(t, h, "GET", "/v1/test?check=nope", ""); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["error"]), "unknown check") {
		t.Errorf("unknown id: %d %v", code, out)
	}
}
