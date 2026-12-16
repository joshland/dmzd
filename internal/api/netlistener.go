// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
	"net"
	"net/http"
	"sync"
	"time"
)

// Listener keeps the API's network listener on the address the applied document asks for (R-API-14, Q-API-3: `api.listen` in gateway.yml). Reconcile
// opens it, moves it or closes it; an address that cannot be bound yet (the LAN is not up at boot) is retried at the next Reconcile, and the failure is
// logged once per distinct error. The TLS certificate, the tokens and the audit log are those of R-API-3, as with `--listen`.
type Listener struct {
	CertFile, KeyFile string
	Tokens            *Tokens
	// Web is the web interface's login (R-API-25); nil: bearer tokens only.
	Web     *webauth.Auth
	Audit   *Audit
	Handler http.Handler
	Log     func(string)
	// Source names what asked for the listener in its log line: "api.listen" (R-API-14) when empty, "admin overlay" for R-OVL-7.
	Source string
	// Provisioning marks the R-SEC-48 listener: its requests carry the provisioning mark from before the token check (Q-SEC-8).
	Provisioning bool

	mu      sync.Mutex
	addr    string // the address served now ("" = closed)
	srv     *http.Server
	lastErr string
}

// Addr is the address served now, "" when the listener is closed.
func (l *Listener) Addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addr
}

// Reconcile makes the listener serve want ("" closes it).
func (l *Listener) Reconcile(want string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if want == l.addr {
		return
	}
	if l.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = l.srv.Shutdown(ctx)
		cancel()
		l.log("API network listener on " + l.addr + " closed")
		l.srv, l.addr = nil, ""
	}
	if want == "" {
		l.lastErr = ""
		return
	}
	ip, err := CheckListenAddr(want)
	if err != nil {
		l.fail(err.Error())
		return
	}
	cert, err := EnsureCert(l.CertFile, l.KeyFile, ip)
	if err != nil {
		l.fail("TLS certificate: " + err.Error())
		return
	}
	ln, err := net.Listen("tcp", want)
	if err != nil {
		l.fail("API network listener on " + want + ": " + err.Error() + " (retried)")
		return
	}
	srv := NetworkServerWeb(want, cert, l.Tokens, l.Web, l.Audit, l.Handler)
	if l.Provisioning {
		srv.Handler = markProvisioning(srv.Handler)
	}
	// R-API-20: a certificate the pair CA issues anew is served from the next handshake on, without closing the listener
	ReloadCert(srv, l.CertFile, l.KeyFile)
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			l.log("API network listener: " + err.Error())
		}
	}()
	l.srv, l.addr, l.lastErr = srv, want, ""
	src := l.Source
	if src == "" {
		src = "api.listen"
	}
	l.log("API on https://" + want + " (bearer tokens; " + src + ")")
}

// Close closes the listener (the daemon stops).
func (l *Listener) Close() { l.Reconcile("") }

func (l *Listener) fail(msg string) {
	if msg != l.lastErr {
		l.log(msg)
	}
	l.lastErr = msg
}

func (l *Listener) log(s string) {
	if l.Log != nil {
		l.Log(s)
	}
}
