// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
)

type fakeEmergency struct {
	started []emergency.Request
	stopped int
	open    bool
}

func (f *fakeEmergency) Start(_ context.Context, r emergency.Request) (emergency.Status, string, error) {
	r, err := emergency.Validate(r)
	if err != nil {
		return emergency.Status{}, "", &emergency.Refusal{Err: err}
	}
	if f.open {
		return emergency.Status{}, "", errAlready
	}
	f.started, f.open = append(f.started, r), true
	return emergency.Status{Open: true, Iface: r.Iface, Address: r.Address, From: r.From, Port: 8443, SecondsLeft: r.Seconds}, "dmzt_once", nil
}
func (f *fakeEmergency) Stop(context.Context) error { f.stopped++; f.open = false; return nil }
func (f *fakeEmergency) Status() emergency.Status {
	if !f.open {
		return emergency.Status{}
	}
	return emergency.Status{Open: true, Address: "203.0.113.5", Port: 8443}
}

type strErr string

func (e strErr) Error() string { return string(e) }

const errAlready = strErr("an emergency listener is already open on 203.0.113.5:8443")

func emergencyCall(t *testing.T, h http.Handler, method, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/v1/emergency", strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// R-API-13: start, status and off over the root socket handler.
func TestEmergencyRoutes_RAPI13_RootSocket(t *testing.T) {
	s, _ := newService(t)
	f := &fakeEmergency{}
	s.Emergency = f
	h := TrustScopeHeader(Handler(s))
	w := emergencyCall(t, h, "POST", `{"iface":"eth0","address":"203.0.113.5","from":"198.51.100.0/24","seconds":600}`, nil)
	if w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var out struct {
		Status emergency.Status `json:"status"`
		Token  string           `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Token != "dmzt_once" || !out.Status.Open {
		t.Errorf("start answer %s", w.Body)
	}
	if w := emergencyCall(t, h, "POST", `{"iface":"eth0","address":"203.0.113.5","from":"198.51.100.0/24"}`, nil); w.Code != 409 {
		t.Errorf("second start: %d", w.Code)
	}
	if w := emergencyCall(t, h, "POST", `{"iface":"eth0","address":"0.0.0.0","from":"198.51.100.0/24"}`, nil); w.Code != 422 {
		t.Errorf("wildcard: %d", w.Code)
	}
	w = emergencyCall(t, h, "GET", "", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "dmzt_once") || !strings.Contains(w.Body.String(), "203.0.113.5") {
		t.Errorf("status: %d %s", w.Code, w.Body)
	}
	if w := emergencyCall(t, h, "DELETE", "", nil); w.Code != 200 || f.stopped != 1 {
		t.Errorf("off: %d stopped %d", w.Code, f.stopped)
	}
	// a key of lower scope (the SSH proxy) is not root
	if w := emergencyCall(t, h, "DELETE", "", map[string]string{ScopeHeader: "apply"}); w.Code != 403 {
		t.Errorf("apply scope on the socket: %d", w.Code)
	}
}

// R-API-13, R-SEC-45: the network listener never serves /v1/emergency, whatever the token; and the emergency listener's own apply token reaches the API
// but not these routes. A real TLS listener on 127.0.0.1.
func TestEmergencyListener_RAPI13_NetworkRefusesEmergencyRoutes(t *testing.T) {
	s, _ := newService(t)
	s.Emergency = &fakeEmergency{}
	dir := t.TempDir()
	cert, err := EnsureCert(filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key"), net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	tk := &Tokens{Path: filepath.Join(dir, "t.json")}
	admin, _, _ := tk.Create("root", "admin")
	apply, _, _ := tk.Create("emergency", "apply")
	srv := NetworkServer("127.0.0.1:0", cert, tk, &Audit{Path: filepath.Join(dir, "a.log")}, Handler(s))
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.ServeTLS(l, "", "") }()
	defer srv.Close()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test
	for _, c := range []struct{ name, method, tok string }{
		{"admin POST", "POST", admin}, {"admin DELETE", "DELETE", admin}, {"admin GET", "GET", admin}, {"apply GET", "GET", apply}, {"no token", "GET", ""},
	} {
		req, _ := http.NewRequest(c.method, "https://"+l.Addr().String()+"/v1/emergency", strings.NewReader(`{}`))
		if c.tok != "" {
			req.Header.Set("Authorization", "Bearer "+c.tok)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s: %d, want 403", c.name, resp.StatusCode)
		}
	}
}

// R-SEC-45: the listener of the daemon: the one token works while it runs and stops working when the listener ends (the token file is the caller's to
// remove; the stop function closes the socket).
func TestEmergencyServe_RSEC45_TokenValidOnlyWhileTheListenerRuns(t *testing.T) {
	s, _ := newService(t)
	dir := t.TempDir()
	tokens := &Tokens{Path: filepath.Join(dir, "etok.json")}
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := probe.Addr().String()
	probe.Close()
	serve := EmergencyServe(Handler(s), tokens, &Audit{Path: filepath.Join(dir, "a.log")}, dir)
	stop, err := serve(addr)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := tokens.Create("emergency", "apply")
	if err != nil {
		t.Fatal(err)
	}
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test
	get := func(tok string) (int, error) {
		req, _ := http.NewRequest("GET", "https://"+addr+"/v1/version", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := get(secret); err != nil || code != 200 {
		t.Fatalf("with the token: %d %v", code, err)
	}
	if code, _ := get("wrong"); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	stop()
	if _, err := get(secret); err == nil {
		t.Error("the listener still answers after stop")
	}
}

// R-API-13: GET /v1/status shows the listener while it is open, without a token.
func TestStatus_RAPI13_ShowsTheOpenListener(t *testing.T) {
	s, _ := newService(t)
	f := &fakeEmergency{open: true}
	s.Emergency = f
	req := httptest.NewRequest("GET", "/v1/status", nil)
	w := httptest.NewRecorder()
	Handler(s).ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), `"emergency"`) || !strings.Contains(w.Body.String(), "203.0.113.5") {
		t.Errorf("status lacks the listener: %s", w.Body)
	}
}
