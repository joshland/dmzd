// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
)

// EmergencyControl is the emergency listener's manager (R-CLI-58, R-API-13); *emergency.Manager is the real one. Its routes are on the root-only unix socket
// and nowhere else.
type EmergencyControl interface {
	Start(ctx context.Context, r emergency.Request) (emergency.Status, string, error)
	Stop(ctx context.Context) error
	Status() emergency.Status
}

// rootOnlyPath is a route no network listener serves, with any token (R-API-13): starting, changing and stopping the emergency listener is root on the box.
func rootOnlyPath(p string) bool {
	return p == "/v1/emergency" || strings.HasPrefix(p, "/v1/emergency/")
}

// denyRootOnly refuses the root-only routes before any authentication, so that a network client learns nothing about them.
func denyRootOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rootOnlyPath(r.URL.Path) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this route is on the root-only unix socket, not on the network"}` + "\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// EmergencyServe returns the Serve function of emergency.Manager: it binds addr with a TLS listener (a certificate made for the address, kept in certDir and
// removed with the listener; TLS 1.3, the hardening and the audit log of every listener, R-API-3) whose handler is h behind the bearer tokens of tokens. The
// bind happens before it returns, so a failure is reported to the command. The stop function closes the listener (in-flight requests get a short grace) and
// removes the certificate.
func EmergencyServe(h http.Handler, tokens *Tokens, audit *Audit, certDir string) func(addr string) (func(), error) {
	return func(addr string) (func(), error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		crt, key := filepath.Join(certDir, "emergency.crt"), filepath.Join(certDir, "emergency.key")
		_ = os.Remove(crt)
		_ = os.Remove(key)
		cert, err := EnsureCert(crt, key, net.ParseIP(host))
		if err != nil {
			return nil, err
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			_ = os.Remove(crt)
			_ = os.Remove(key)
			return nil, err
		}
		srv := NetworkServer(addr, cert, tokens, audit, h)
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		go func() { _ = srv.ServeTLS(l, "", "") }()
		return func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if srv.Shutdown(ctx) != nil {
				_ = srv.Close()
			}
			_ = os.Remove(crt)
			_ = os.Remove(key)
		}, nil
	}
}
