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
	"sync"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// captureRunner is a fake runner: no tcpdump runs in a test. It records the commands; started is closed when the first one runs, release lets it end.
type captureRunner struct {
	mu      sync.Mutex
	cmds    []apply.Cmd
	res     apply.Result
	started chan struct{}
	release chan struct{}
}

func (c *captureRunner) Run(_ context.Context, cmd apply.Cmd) apply.Result {
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd)
	first := len(c.cmds) == 1
	c.mu.Unlock()
	if c.started != nil && first {
		close(c.started)
		<-c.release
	}
	return c.res
}

const natLeakOutput = "1700000000.1 IP 10.10.0.5.40000 > 93.184.216.34.443: Flags [S], seq 1, win 64240, length 0\n" +
	"1700000000.2 ARP, Request who-has 10.10.0.1 tell 10.10.0.5, length 28\n"

func capService(t *testing.T, run apply.Runner) *Service {
	s, _ := newService(t)
	s.CaptureRunner = run
	return s
}

func postCapture(h http.Handler, token, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/v1/capture", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// R-AI-13: the capture scope is not on the ladder: it reaches the capture route and nothing else; apply and plan do not reach it; admin does; and `dmzd token
// create NAME capture` (Tokens.Create) accepts it.
func TestCapture_RAI13_ScopeIsNarrow(t *testing.T) {
	h, tk, _ := authChain(t)
	secrets := map[string]string{}
	for _, sc := range append(append([]string{}, Scopes...), CaptureScope) {
		s, _, err := tk.Create("t-"+sc, sc)
		if err != nil {
			t.Fatalf("create %s: %v", sc, err)
		}
		secrets[sc] = s
	}
	for _, tc := range []struct {
		scope, method, path string
		ok                  bool
	}{
		{"capture", "POST", "/v1/capture", true},
		{"admin", "POST", "/v1/capture", true},
		{"apply", "POST", "/v1/capture", false},
		{"plan", "POST", "/v1/capture", false},
		{"read", "POST", "/v1/capture", false},
		{"capture", "GET", "/v1/version", false},
		{"capture", "GET", "/v1/status", false},
		{"capture", "POST", "/v1/plan", false},
		{"capture", "POST", "/v1/apply", false},
		{"capture", "GET", "/v1/tokens", false},
	} {
		code := doReq(h, tc.method, tc.path, secrets[tc.scope], "{}")
		if tc.ok && (code == 401 || code == 403) || !tc.ok && code != 403 {
			t.Errorf("%s token on %s %s: %d (want allowed=%v)", tc.scope, tc.method, tc.path, code, tc.ok)
		}
	}
	if !CommonScope(CaptureScope) {
		t.Error("the capture scope is common to an HA pair (R-API-23)")
	}
}

// R-AI-13, R-API-23: capture tokens replicate to the backup like the four common scopes.
func TestCapture_RAI13_TokenReplicates(t *testing.T) {
	tk := &Tokens{Path: filepath.Join(t.TempDir(), "tokens.json")}
	res, err := tk.Replace([]Token{tok("aa", CaptureScope), tok("bb", PeerScope)})
	if err != nil || len(res.Added) != 1 || res.Added[0] != "aa" {
		t.Fatalf("%+v %v", res, err)
	}
}

// R-AI-13: the typed body is validated against the model's interfaces; the run is the argv of R-AI-12; the answer holds the packets and the findings, a
// private source leaving the WAN is the missing-nat finding, and the audit line carries who and the filter and the counts.
func TestCapture_RAI13_RunsAnalysesAndAudits(t *testing.T) {
	run := &captureRunner{res: apply.Result{Stdout: natLeakOutput}}
	s := capService(t, run)
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	audit := &Audit{Path: filepath.Join(dir, "audit.log")}
	h := audit.Middleware("", RequireToken(tk, Handler(s)))
	secret, _, _ := tk.Create("assistant", CaptureScope)

	code, out := postCapture(h, secret, `{"interface":"wan0","hosts":["93.184.216.34"],"ports":[443],"protocol":"tcp","direction":"out","max_packets":50}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if len(run.cmds) != 4 || run.cmds[1].Argv[0] != "conntrack" { // tcpdump, then the three read-only conntrack lookups of the one flow (R-AI-12 item 5)
		t.Fatalf("commands: %v", run.cmds)
	}
	got := strings.Join(run.cmds[0].Argv, " ")
	if !strings.HasPrefix(got, "tcpdump -nn -tt -l -p -i wan0 -Q out -c 50 -s 96 -- ") || run.cmds[0].Shell != "" {
		t.Errorf("argv: %q", got)
	}
	if out["role"] != "wan" || out["packet_count"] != float64(1) || out["truncated"] != false {
		t.Errorf("answer: %v", out)
	}
	fs, _ := out["findings"].([]any)
	if len(fs) == 0 || fs[0].(map[string]any)["id"] != "missing-nat" {
		t.Errorf("findings: %v", out["findings"])
	}
	b, _ := os.ReadFile(audit.Path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 1 {
		t.Fatalf("one audit line per capture: %q", b)
	}
	var al map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &al)
	if !strings.Contains(al["actor"].(string), "assistant") || al["capture_interface"] != "wan0" || al["capture_packets"] != float64(1) ||
		al["path"] != "/v1/capture" || al["capture_findings"].([]any)[0] != "missing-nat" {
		t.Errorf("audit: %v", al)
	}
}

// R-AI-13: a refusal runs nothing: an interface the model does not have, a client-made expression, a value over a cap, no host or port, a bad address.
func TestCapture_RAI13_Refusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"unknown interface", `{"interface":"eth9","ports":[80]}`, 422},
		{"not a configured name", `{"interface":"lo","ports":[80]}`, 422},
		{"filter expression", `{"interface":"wan0","filter":"port 80 or host 1.1.1.1"}`, 400},
		{"over the cap", `{"interface":"wan0","ports":[80],"max_packets":501}`, 422},
		{"no host or port", `{"interface":"wan0"}`, 422},
		{"bad host", `{"interface":"wan0","hosts":["1.1.1.1; reboot"]}`, 422},
		{"not json", `port 80`, 400},
	} {
		run := &captureRunner{}
		s := capService(t, run)
		code, out := postCapture(Handler(s), "", tc.body)
		if code != tc.code || len(run.cmds) != 0 {
			t.Errorf("%s: %d %v, commands %v (want %d and none)", tc.name, code, out, run.cmds, tc.code)
		}
	}
	// the model's LAN interface is accepted
	run := &captureRunner{}
	if code, out := postCapture(Handler(capService(t, run)), "", `{"interface":"lan0","ports":[80]}`); code != 200 || out["role"] != "lan" {
		t.Errorf("lan0: %d %v", code, out)
	}
}

// R-AI-13: one capture at a time; a second request answers 429 with a message and runs nothing.
func TestCapture_RAI13_OneAtATime(t *testing.T) {
	run := &captureRunner{started: make(chan struct{}), release: make(chan struct{})}
	s := capService(t, run)
	h := Handler(s)
	done := make(chan int)
	go func() { c, _ := postCapture(h, "", `{"interface":"wan0","ports":[80]}`); done <- c }()
	<-run.started
	code, out := postCapture(h, "", `{"interface":"wan0","ports":[81]}`)
	if code != http.StatusTooManyRequests || !strings.Contains(out["error"].(string), "one capture runs at a time") {
		t.Errorf("second capture: %d %v", code, out)
	}
	close(run.release)
	if c := <-done; c != 200 {
		t.Errorf("first capture: %d", c)
	}
	if code, _ := postCapture(h, "", `{"interface":"wan0","ports":[82]}`); code != 200 {
		t.Errorf("a capture after the first ended: %d", code)
	}
	if len(run.cmds) != 2 { // tcpdump only: the fake's output holds no TCP or UDP flow to look up
		t.Errorf("commands: %d", len(run.cmds))
	}
}

// R-AI-13: the route is in openapi.json with the capture scope, and the scope table agrees.
func TestCapture_RAI13_OpenAPIDocumentsTheRoute(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	op := doc.Paths["/v1/capture"]["post"]
	if op == nil || op["x-scope"] != CaptureScope || needScope("POST", "/v1/capture") != CaptureScope {
		t.Errorf("openapi: %v, needScope %q", op, needScope("POST", "/v1/capture"))
	}
}

// R-AI-13: at most 100 packets come back, truncated says so, and the findings are computed on all the packets read; a tcpdump that fails is a 502.
func TestCapture_RAI13_BoundedAnswerAndTcpdumpFailure(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 150; i++ {
		sb.WriteString("1700000000.1 IP 10.10.0.5.40000 > 93.184.216.34.443: Flags [S], seq 1, win 64240, length 0\n")
	}
	s := capService(t, &captureRunner{res: apply.Result{Stdout: sb.String()}})
	code, out := postCapture(Handler(s), "", `{"interface":"wan0","ports":[443],"max_packets":500}`)
	if code != 200 || out["truncated"] != true || len(out["packets"].([]any)) != CaptureMaxReturned || out["packet_count"] != float64(150) {
		t.Errorf("bounded: %d %v", code, out["truncated"])
	}
	s = capService(t, &captureRunner{res: apply.Result{Code: 1, Stderr: "tcpdump: wan0: No such device exists\n"}})
	code, out = postCapture(Handler(s), "", `{"interface":"wan0","ports":[443]}`)
	if code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "No such device") {
		t.Errorf("failure: %d %v", code, out)
	}
}
