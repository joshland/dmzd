// SPDX-License-Identifier: GPL-2.0-only

package remote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// fakeAPI is an in-memory dmzd: net.Pipe connections served by an http.Server handler that records what reached it.
type fakeAPI struct {
	mu   sync.Mutex
	seen []*http.Request
	body []string
}

func (f *fakeAPI) dial(context.Context) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		br := bufio.NewReader(s)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(req.Body)
		f.mu.Lock()
		f.seen = append(f.seen, req)
		f.body = append(f.body, string(b))
		f.mu.Unlock()
		_, _ = fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Secret: leak\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}\n")
	}()
	return c, nil
}

func run(t *testing.T, scope, reqs string) (string, *fakeAPI, string) {
	t.Helper()
	f := &fakeAPI{}
	audit := &api.Audit{Path: filepath.Join(t.TempDir(), "audit.log")}
	var out bytes.Buffer
	_ = RunProxy(context.Background(), ProxyConfig{Scope: scope, Name: "alice", Dial: f.dial, Audit: audit}, strings.NewReader(reqs), &out)
	b, _ := os.ReadFile(audit.Path)
	return out.String(), f, string(b)
}

func req(method, path, extra, body string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: x\r\n%sContent-Length: %d\r\n\r\n%s", method, path, extra, len(body), body)
}

func TestProxy_ScopeTable(t *testing.T) {
	tests := []struct {
		scope, method, path string
		want                int
	}{
		{"read", "GET", "/v1/status", 200},
		{"read", "GET", "/v1/doctor", 200},
		{"read", "GET", "/v1/test", 200}, // R-CLI-47
		{"read", "POST", "/v1/plan", 403},
		{"plan", "POST", "/v1/plan", 200},
		{"plan", "POST", "/v1/validate", 200},
		{"plan", "POST", "/v1/apply", 403},
		{"plan", "POST", "/v1/rollback", 403},
		{"apply", "POST", "/v1/apply", 200},
		{"apply", "GET", "/v1/audit", 403},
		{"admin", "GET", "/v1/audit", 200},
		{"bogus", "GET", "/v1/status", 0},
	}
	for _, tc := range tests {
		t.Run(tc.scope+" "+tc.method+" "+tc.path, func(t *testing.T) {
			out, f, _ := run(t, tc.scope, req(tc.method, tc.path, "", "{}"))
			if tc.want == 0 {
				if out != "" {
					t.Fatalf("an invalid scope must refuse everything, got %q", out)
				}
				return
			}
			if !strings.HasPrefix(out, fmt.Sprintf("HTTP/1.1 %d", tc.want)) {
				t.Fatalf("want %d, got %q", tc.want, out)
			}
			if (tc.want == 403) != (len(f.seen) == 0) {
				t.Fatalf("a refused call must not reach the API, and an allowed one must: seen %d", len(f.seen))
			}
			if tc.want == 403 && !strings.Contains(out, "scope "+tc.scope+" is not enough") {
				t.Fatalf("the refusal should say why: %q", out)
			}
		})
	}
}

func TestProxy_ScopeUsesAPITable(t *testing.T) {
	for _, p := range []string{"/v1/plan", "/v1/apply", "/v1/tokens", "/v1/status", "/v1/sync/push"} {
		out, _, _ := run(t, "read", req("POST", p, "", ""))
		allowed := strings.HasPrefix(out, "HTTP/1.1 200")
		if allowed != (api.NeedScope("POST", p) == "read") {
			t.Fatalf("%s: proxy and api.NeedScope disagree", p)
		}
	}
}

func TestProxy_HeadersStripped(t *testing.T) {
	out, f, _ := run(t, "plan", req("POST", "/v1/plan", "Authorization: Bearer stolen\r\nCookie: a=b\r\nX-Forwarded-For: 1.2.3.4\r\nContent-Type: application/yaml\r\n", "a: 1"))
	if !strings.HasPrefix(out, "HTTP/1.1 200") || len(f.seen) != 1 {
		t.Fatalf("not relayed: %q", out)
	}
	h := f.seen[0].Header
	if h.Get("Authorization") != "" || h.Get("Cookie") != "" || h.Get("X-Forwarded-For") != "" {
		t.Fatalf("client headers leaked to the API: %v", h)
	}
	if h.Get("Content-Type") != "application/yaml" || f.body[0] != "a: 1" {
		t.Fatalf("content type or body lost: %v %q", h, f.body[0])
	}
	if strings.Contains(out, "X-Secret") {
		t.Fatalf("response headers other than Content-Type must not pass: %q", out)
	}
}

func TestProxy_Limits(t *testing.T) {
	tests := map[string]string{
		"big body":   fmt.Sprintf("POST /v1/plan HTTP/1.1\r\nContent-Length: %d\r\n\r\n", MaxBody+1),
		"chunked":    "POST /v1/plan HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"big header": "GET /v1/status HTTP/1.1\r\nX: " + strings.Repeat("a", MaxHeader+10) + "\r\n\r\n",
		"dotdot":     "GET /v1/../v1/tokens HTTP/1.1\r\n\r\n",
		"encoded":    "GET /v1/%74okens HTTP/1.1\r\n\r\n",
		"absolute":   "GET http://evil/v1/status HTTP/1.1\r\n\r\n",
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			out, f, _ := run(t, "admin", in)
			if len(f.seen) != 0 || strings.HasPrefix(out, "HTTP/1.1 200") {
				t.Fatalf("must be refused: %q", out)
			}
			if !strings.HasPrefix(out, "HTTP/1.1 4") {
				t.Fatalf("want a 4xx answer: %q", out)
			}
		})
	}
}

func TestProxy_AuditNamesKey(t *testing.T) {
	_, _, log := run(t, "plan", req("POST", "/v1/plan", "", "doc")+req("POST", "/v1/apply", "", "doc"))
	lines := strings.Split(strings.TrimSpace(log), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 audit lines (the refusal too), got %q", log)
	}
	var a, b map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &a)
	_ = json.Unmarshal([]byte(lines[1]), &b)
	if a["actor"] != "ssh:alice" || a["status"] != float64(200) || b["actor"] != "ssh:alice" || b["status"] != float64(403) {
		t.Fatalf("audit lines: %v %v", a, b)
	}
}

func TestProxy_Pipelined(t *testing.T) {
	out, f, _ := run(t, "read", req("GET", "/v1/status", "", "")+req("GET", "/v1/version", "", ""))
	if strings.Count(out, "HTTP/1.1 200") != 2 || len(f.seen) != 2 {
		t.Fatalf("two requests on one stream: %q", out)
	}
}

func TestParseHost(t *testing.T) {
	tests := []struct {
		in, dest, port string
		bad            bool
	}{
		{"fw", "fw", "", false},
		{"root@fw:2222", "root@fw", "2222", false},
		{"alice@[::1]:22", "alice@::1", "22", false},
		{"::1", "::1", "", false},
		{"-oProxyCommand=x", "", "", true},
		{"u@h:port", "", "", true},
		{"", "", "", true},
	}
	for _, tc := range tests {
		d, p, err := ParseHost(tc.in)
		if (err != nil) != tc.bad || d != tc.dest || p != tc.port {
			t.Errorf("%q: got %q %q %v", tc.in, d, p, err)
		}
	}
}

// the fake ssh: this test binary re-executed. It records its arguments and answers one request like a proxy would.
func TestMain(m *testing.M) {
	if rec := os.Getenv("FAKE_SSH_RECORD"); rec != "" {
		_ = os.WriteFile(rec, []byte(strings.Join(os.Args[1:], "\n")), 0o600)
		req, err := http.ReadRequest(bufio.NewReader(os.Stdin))
		if err != nil {
			os.Exit(1)
		}
		b, _ := io.ReadAll(req.Body)
		body := fmt.Sprintf("%s %s %s", req.Method, req.URL.Path, b)
		fmt.Printf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestClient_FramesRequestsThroughSSH(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "args")
	t.Setenv("FAKE_SSH_RECORD", rec)
	self, _ := os.Executable()
	c := &Client{Host: "alice@fw.example:2222", Identity: "/k/id", SSH: self,
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, name, args...)
		}}
	resp, err := c.HTTP().Post("http://dmzd/v1/plan", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "POST /v1/plan hello" {
		t.Fatalf("body %q", b)
	}
	got, _ := os.ReadFile(rec)
	args := strings.Split(string(got), "\n")
	has := func(s string) bool {
		for _, a := range args {
			if a == s {
				return true
			}
		}
		return false
	}
	for _, w := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "-T", "alice@fw.example", "2222", "/k/id", "dmzd", "proxy"} {
		if !has(w) {
			t.Errorf("ssh args lack %q: %v", w, args)
		}
	}
	for _, a := range args {
		if strings.Contains(a, "StrictHostKeyChecking=no") || strings.Contains(a, "UserKnownHostsFile") {
			t.Errorf("host key checking must stay on: %q", a)
		}
	}
}

func TestClient_SSHMissing(t *testing.T) {
	c := &Client{Host: "fw", SSH: "/nonexistent/ssh"}
	if _, err := c.HTTP().Get("http://dmzd/v1/status"); err == nil || !strings.Contains(err.Error(), "ssh") {
		t.Fatalf("want an ssh error, got %v", err)
	}
}

// TestProxy_RSEC39_ScopeReachesTheDaemon: the key's scope goes to the daemon in X-Dmz-Scope, whatever the client puts there, so that the daemon can refuse a
// change to a protected key below admin; a peer-scope key is refused at start.
func TestProxy_RSEC39_ScopeReachesTheDaemon(t *testing.T) {
	for _, scope := range []string{"read", "plan", "apply", "admin"} {
		_, f, _ := run(t, scope, req("GET", "/v1/status", "X-Dmz-Scope: admin\r\n", ""))
		if len(f.seen) != 1 || f.seen[0].Header.Get(api.ScopeHeader) != scope {
			t.Errorf("scope %s: the daemon saw %v", scope, f.seen)
		}
	}
	if err := (&ProxyConfig{Scope: "peer", Name: "k"}).Validate(); err == nil {
		t.Error("an ssh key of scope peer was accepted")
	}
}
