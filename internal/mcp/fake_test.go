// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	planTok  = "dmzt_PLANTOKENVALUE0123456789ABCDEF"
	applyTok = "dmzt_APPLYTOKENVALUE0123456789ABCDEF"
	capTok   = "dmzt_CAPTURETOKENVALUE0123456789ABCDEF"
	planHash = "HASH-ONE-0123456789"
	pendID   = "PENDING-1"
)

// fakeDmzd is a dmzd API: it checks the bearer token by scope and, with leak set, echoes the Authorization header in every error body and header.
type fakeDmzd struct {
	mu      sync.Mutex
	leak    bool
	hits    []string
	scrapes int    // /metrics calls: the counters grow with each
	status  string // the body of GET /v1/status ("" the default)
	syncSt  string // the body of GET /v1/sync/status ("" a 404)
	syncErr string // GET /v1/sync/status answers 500 with this error
	capBody string // the body of the last POST /v1/capture
}

func (f *fakeDmzd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.hits = append(f.hits, r.Method+" "+r.URL.Path)
	leak := f.leak
	status, syncSt, syncErr := f.status, f.syncSt, f.syncErr
	f.mu.Unlock()
	fail := func(code int, msg string) {
		if leak {
			w.Header().Set("X-Echo", auth)
			msg += " " + auth
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		b, _ := json.Marshal(map[string]any{"error": msg})
		_, _ = w.Write(b)
	}
	scope := map[string]string{"/v1/apply": applyTok, "/v1/confirm": applyTok, "/v1/rollback": applyTok, "/v1/capture": capTok}
	want := scope[r.URL.Path]
	if want == "" {
		want = planTok
	}
	if auth != "Bearer "+want {
		fail(http.StatusUnauthorized, "the token is not accepted")
		return
	}
	switch r.URL.Path {
	case "/v1/status":
		if status != "" {
			_, _ = io.WriteString(w, status)
			return
		}
		_, _ = io.WriteString(w, `{"version":"9.9.9","pending":null}`)
	case "/v1/sync/status":
		switch {
		case syncErr != "":
			fail(http.StatusInternalServerError, syncErr)
		case syncSt != "":
			_, _ = io.WriteString(w, syncSt)
		default:
			fail(http.StatusNotFound, "no such endpoint")
		}
	case "/v1/test":
		if r.URL.Query().Get("check") == "nope" {
			fail(http.StatusBadRequest, `unknown check "nope"`)
			return
		}
		_, _ = io.WriteString(w, `{"version":"9.9.9","exit":0,"results":[{"id":"config","result":"pass","text":"valid"}]}`)
	case "/v1/capture":
		f.mu.Lock()
		f.capBody = string(body)
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"interface":"wan0","role":"wan","packet_count":1,"packets":[],"truncated":false,"findings":[{"id":"missing-nat","severity":"defect","summary":"private source leaves the WAN","evidence":[],"hint":"see R-NAT-8; dmzctl conn nat-heal"}]}`)
	case "/v1/config":
		_, _ = io.WriteString(w, "schema_version: 2\n")
	case "/v1/plan":
		if strings.Contains(string(body), "invalid_marker") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"error":"the document is invalid","errors":["bad thing"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"hash":"`+planHash+`","files":[]}`)
	case "/v1/apply":
		var req struct {
			Hash string `json:"hash"`
		}
		_ = json.Unmarshal(body, &req)
		if req.Hash != planHash {
			fail(http.StatusConflict, "the plan is stale")
			return
		}
		_, _ = io.WriteString(w, `{"pending":{"id":"`+pendID+`","deadline":"2030-01-01T00:00:00Z"},"report":{}}`)
	case "/v1/confirm":
		if !strings.Contains(string(body), pendID) {
			fail(http.StatusConflict, "no such apply")
			return
		}
		_, _ = io.WriteString(w, `{"confirmed":true}`)
	case "/metrics":
		f.mu.Lock()
		f.scrapes++
		n := f.scrapes
		f.mu.Unlock()
		_, _ = io.WriteString(w, "# HELP dmz_link_rx_dropped_total received packets dropped by the interface\n# TYPE dmz_link_rx_dropped_total counter\n"+
			"dmz_link_rx_dropped_total{iface=\"wan0\"} "+strconv.Itoa(100+40*n)+"\ndmz_link_rx_dropped_total{iface=\"lan0\"} 0\n"+
			"# HELP dmz_link_rx_bytes_total bytes received on the interface\n# TYPE dmz_link_rx_bytes_total counter\ndmz_link_rx_bytes_total{iface=\"wan0\"} "+strconv.Itoa(5000*n)+"\n"+
			"# HELP dmz_conntrack_entries connection tracking entries in use\n# TYPE dmz_conntrack_entries gauge\ndmz_conntrack_entries "+strconv.Itoa(1000+n)+"\n")
	case "/metrics/node":
		_, _ = io.WriteString(w, "# TYPE node_load1 gauge\nnode_load1 0.5\n")
	case "/metrics/node/slow":
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"the node exporter does not answer: install dmzd-prometheus"}`)
	case "/v1/alerts":
		_, _ = io.WriteString(w, `{"alerts":[{"id":"AL-SVC-1","severity":"critical","subject":"kea-dhcp4.service","firing":true}]}`)
	case "/v1/rollback":
		_, _ = io.WriteString(w, `{"rolled_back":true}`)
	default:
		fail(http.StatusNotFound, "no such endpoint")
	}
}

// tlsAPI starts the fake over HTTPS and returns its URL and the SHA-256 pin of its certificate.
func tlsAPI(t *testing.T, f *fakeDmzd) (string, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(f)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the pin test makes the handshake fail on purpose
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	return srv.URL, hex.EncodeToString(sum[:])
}

// unixAPI serves the fake on a unix socket.
func unixAPI(t *testing.T, f *fakeDmzd) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dmzmcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// tokenFiles writes the plan and apply token files (mode 0600) in dir.
func tokenFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	p := writeFile(t, dir, "plan.token", planTok+"\n", 0o600)
	a := writeFile(t, dir, "apply.token", applyTok+"\n", 0o600)
	return p, a
}
