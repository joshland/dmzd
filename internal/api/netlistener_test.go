// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func tlsUp(addr string) bool {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) // #nosec: the test only asks "is it TLS"
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// TestListener_RAPI14_FollowsTheDocument: the network listener opens on the address it is given, moves when the address changes, closes on "", serves
// TLS behind the token check, logs a bind failure once and binds on a later Reconcile (the address not up yet at boot).
func TestListener_RAPI14_FollowsTheDocument(t *testing.T) {
	dir := t.TempDir()
	var logs []string
	l := &Listener{CertFile: filepath.Join(dir, "api.crt"), KeyFile: filepath.Join(dir, "api.key"), Tokens: &Tokens{Path: filepath.Join(dir, "tokens.json")},
		Audit: &Audit{Path: filepath.Join(dir, "audit.log")}, Handler: http.NotFoundHandler(), Log: func(s string) { logs = append(logs, s) }}
	a, b := freePort(t), freePort(t)
	l.Reconcile(a)
	if l.Addr() != a || !tlsUp(a) {
		t.Fatalf("not serving TLS on %s (logs %v)", a, logs)
	}
	l.Reconcile(b)
	if l.Addr() != b || !tlsUp(b) || tlsUp(a) {
		t.Fatalf("did not move from %s to %s", a, b)
	}
	l.Reconcile("")
	if l.Addr() != "" || tlsUp(b) {
		t.Fatal("did not close")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := busy.Addr().String()
	n := len(logs)
	l.Reconcile(c)
	l.Reconcile(c)
	if l.Addr() != "" || len(logs) != n+1 || !strings.Contains(logs[n], "retried") {
		t.Fatalf("a bind failure must leave it closed and log once: %v", logs[n:])
	}
	_ = busy.Close()
	l.Reconcile(c)
	if l.Addr() != c || !tlsUp(c) {
		t.Fatal("did not bind once the address was free")
	}
	l.Close()
}
