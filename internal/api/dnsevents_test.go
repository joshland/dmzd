// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeNames answers the names daemon's socket protocol and records the requests it got.
func fakeNames(t *testing.T) (sock string, got func() []map[string]any) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "dnsnames.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var reqs []map[string]any
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadBytes('\n')
				var rq map[string]any
				_ = json.Unmarshal(line, &rq)
				mu.Lock()
				reqs = append(reqs, rq)
				mu.Unlock()
				_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
			}()
		}
	}()
	return sock, func() []map[string]any { mu.Lock(); defer mu.Unlock(); return append([]map[string]any(nil), reqs...) }
}

const oneEvent = `{"events":[{"event":"lease4_committed","address":"192.168.17.50","hostname":"printer","mac":"02:00:00:aa:bb:cc","valid_lft":3600}]}`

// TestDNSEvents_QDNS6_AcceptedAndMarkedRemote: events posted to the API reach the names daemon marked remote (so they are not forwarded again).
func TestDNSEvents_QDNS6_AcceptedAndMarkedRemote(t *testing.T) {
	s, _ := newService(t)
	sock, got := fakeNames(t)
	s.NamesSocket = sock
	code, out := call(t, Handler(s), "POST", "/v1/dns/events", oneEvent)
	if code != 200 || out["accepted"] != float64(1) {
		t.Fatalf("%d %v", code, out)
	}
	reqs := got()
	if len(reqs) != 1 || reqs[0]["cmd"] != "event" || reqs[0]["remote"] != true {
		t.Fatalf("daemon got %v", reqs)
	}
}

// TestDNSEvents_QDNS6_BadEventsRefused: an unknown type, a non-address, an empty or a huge batch never reach the daemon.
func TestDNSEvents_QDNS6_BadEventsRefused(t *testing.T) {
	s, _ := newService(t)
	sock, got := fakeNames(t)
	s.NamesSocket = sock
	var many []string
	for i := 0; i <= maxDNSEvents; i++ {
		many = append(many, `{"event":"lease4_release","address":"192.168.17.9"}`)
	}
	for name, body := range map[string]string{
		"unknown type": `{"events":[{"event":"rm_rf","address":"192.168.17.5"}]}`,
		"no address":   `{"events":[{"event":"lease4_release","address":"not-an-ip"}]}`,
		"empty":        `{"events":[]}`,
		"not json":     `{`,
		"too many":     `{"events":[` + strings.Join(many, ",") + `]}`,
	} {
		if code, out := call(t, Handler(s), "POST", "/v1/dns/events", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if n := len(got()); n != 0 {
		t.Fatalf("%d bad requests reached the daemon", n)
	}
}

// TestDNSEvents_QDNS6_DaemonDownIs502: the answer says the daemon is not reachable.
func TestDNSEvents_QDNS6_DaemonDownIs502(t *testing.T) {
	s, _ := newService(t)
	s.NamesSocket = filepath.Join(t.TempDir(), "none.sock")
	if code, _ := call(t, Handler(s), "POST", "/v1/dns/events", oneEvent); code != http.StatusBadGateway {
		t.Fatalf("%d", code)
	}
}

// TestDNSForward_QDNS6_GoesToThePeer: /v1/dns/forward posts the events to the peer's /v1/dns/events with the peer token; with no peer it is a 502.
func TestDNSForward_QDNS6_GoesToThePeer(t *testing.T) {
	s, _ := newService(t)
	var path, auth, body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		b := new(strings.Builder)
		_, _ = bufioCopy(b, r)
		body = b.String()
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	s.PeerOverride = &PeerClient{BaseURL: srv.URL, Token: "peer-secret", CertSHA256: hex.EncodeToString(sum[:])}
	code, out := call(t, Handler(s), "POST", "/v1/dns/forward", oneEvent)
	if code != 200 || out["forwarded"] != float64(1) {
		t.Fatalf("%d %v", code, out)
	}
	if path != "/v1/dns/events" || auth != "Bearer peer-secret" || !strings.Contains(body, `"address":"192.168.17.50"`) {
		t.Fatalf("peer got %s %s %s", path, auth, body)
	}
	s2, _ := newService(t) // no admin.peer in the document, no override
	if code, _ := call(t, Handler(s2), "POST", "/v1/dns/forward", oneEvent); code != http.StatusBadGateway {
		t.Fatalf("no peer: %d", code)
	}
}

func bufioCopy(b *strings.Builder, r *http.Request) (int64, error) {
	buf := make([]byte, 4096)
	var n int64
	for {
		k, err := r.Body.Read(buf)
		b.Write(buf[:k])
		n += int64(k)
		if err != nil {
			return n, nil
		}
	}
}

// TestScope_QDNS6_EventsTokenCanOnlyPostEvents: the narrow scope posts lease events and does nothing else; read and plan tokens cannot post them; apply and admin can.
func TestScope_QDNS6_EventsTokenCanOnlyPostEvents(t *testing.T) {
	cases := []struct {
		scope, method, path string
		want                bool
	}{
		{"events", "POST", "/v1/dns/events", true},
		{"events", "GET", "/v1/status", false},
		{"events", "GET", "/v1/config", false},
		{"events", "POST", "/v1/apply", false},
		{"events", "POST", "/v1/dns/forward", false},
		{"read", "POST", "/v1/dns/events", false},
		{"plan", "POST", "/v1/dns/events", false},
		{"apply", "POST", "/v1/dns/events", true},
		{"admin", "POST", "/v1/dns/events", true},
		{"apply", "POST", "/v1/dns/forward", true},
		{"read", "POST", "/v1/dns/forward", false},
		{"", "POST", "/v1/dns/events", false},
		{"bogus", "POST", "/v1/dns/events", false},
	}
	for _, c := range cases {
		if got := ScopeAllows(c.scope, NeedScope(c.method, c.path)); got != c.want {
			t.Errorf("scope %q %s %s: allowed %v, want %v", c.scope, c.method, c.path, got, c.want)
		}
	}
	tk := &Tokens{Path: filepath.Join(t.TempDir(), "tokens.json")}
	if _, _, err := tk.Create("dhcp", "events"); err != nil {
		t.Fatalf("an events token cannot be created: %v", err)
	}
	if _, _, err := tk.Create("x", "nonsense"); err == nil {
		t.Fatal("a nonsense scope is accepted")
	}
}
