// SPDX-License-Identifier: GPL-2.0-only

package acme

import (
	"context"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const challengePrefix = "/.well-known/acme-challenge/"

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Responder answers GET /.well-known/acme-challenge/<token> with the key authorization of a token that is pending, and 404 for everything else
// (R-ACME-4). It holds nothing between orders: Present and the cleanup it returns add and remove a token.
type Responder struct {
	mu      sync.Mutex
	pending map[string]string
}

// Present is the Present function of Client.Obtain.
func (r *Responder) Present(token, keyAuth string) (func(), error) {
	if !tokenRE.MatchString(token) {
		return nil, errors.New("acme: the token is not base64url")
	}
	r.mu.Lock()
	if r.pending == nil {
		r.pending = map[string]string{}
	}
	r.pending[token] = keyAuth
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.pending, token)
		r.mu.Unlock()
	}, nil
}

// Handler serves the pending tokens, only GET and HEAD, as text/plain without a redirect.
func (r *Responder) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(req.URL.Path, challengePrefix) {
			http.NotFound(w, req)
			return
		}
		tok := strings.TrimPrefix(req.URL.Path, challengePrefix)
		r.mu.Lock()
		ka, ok := r.pending[tok]
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(ka))
	})
}

// Open listens on addr (an IP:port, never a wildcard: R-ACME-4) and serves the responder until the returned stop is called. The caller opens the
// listener for one order and calls stop after it, so port 80 is never left open. The address actually bound is returned (for port 0).
func (r *Responder) Open(addr string) (bound string, stop func(), err error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		return "", nil, errors.New("acme: the responder needs a specific listen address, not a wildcard or a name")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: r.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() { _ = srv.Serve(ln); close(done) }()
	return ln.Addr().String(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
		<-done
	}, nil
}
