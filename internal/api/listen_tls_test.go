// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// TestListen_RAPI8_RealListenerPythonLikeClient: the listener dmzd serve starts (ListenAndServeTLS on a real socket, TLS 1.3 only, a self-signed
// certificate) completes a handshake with a client that behaves like Python's ssl.create_default_context() with CERT_NONE (TLS 1.3, ALPN http/1.1
// only, no verification) and answers /v1/version: 200 with a read token, 401 without one or with a wrong one (R-API-8, R-API-3). Runs 243 and 248 saw
// handshake timeouts from a LAN client; this pins that the server side is not the cause (the cause was a ClientHello over the 1500-byte link).
func TestListen_RAPI8_RealListenerPythonLikeClient(t *testing.T) {
	s, _ := newService(t)
	dir := t.TempDir()
	cert, err := EnsureCert(filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key"), net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	tk := &Tokens{Path: filepath.Join(dir, "t.json")}
	secret, _, _ := tk.Create("ci", "read")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NetworkServer(l.Addr().String(), cert, tk, &Audit{Path: filepath.Join(dir, "a.log")}, Handler(s))
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(l, "", "") }() // what ListenAndServeTLS("", "") does after its Listen
	defer func() {
		_ = srv.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	}()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}, //nolint:gosec // CERT_NONE, as the rig client
	}}
	for _, c := range []struct {
		name, auth string
		want       int
	}{{"read token", "Bearer " + secret, 200}, {"no token", "", 401}, {"wrong token", "Bearer nope", 401}} {
		req, _ := http.NewRequest("GET", "https://"+l.Addr().String()+"/v1/version", nil)
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
}
