// SPDX-License-Identifier: GPL-2.0-only

// Package remote carries the dmzd API over SSH (Q-REMOTE-1 option C): `dmzd proxy` is the forced command of an authorized key and relays
// HTTP/1.1 requests from stdin to the root-only unix socket, enforcing the key's scope; Client is the other end.
package remote

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// Limits of the proxy: a client is untrusted up to its scope.
const (
	MaxHeader   = 64 << 10 // request line and headers
	MaxBody     = 4 << 20  // request body (the API's own bound)
	MaxResponse = 16 << 20 // response body relayed back
)

// forwardedHeaders are the only request headers that reach the API. Authorization and everything else is dropped.
var forwardedHeaders = []string{"Content-Type", "Accept"}

// ProxyConfig configures RunProxy.
type ProxyConfig struct {
	Scope string // read, plan, apply or admin
	Name  string // the key's name, recorded in the audit log
	// Dial opens the connection to the API (the unix socket).
	Dial  func(ctx context.Context) (net.Conn, error)
	Audit *api.Audit
}

// Validate checks the scope and name.
func (c *ProxyConfig) Validate() error {
	if !api.ScopeAllows(c.Scope, "read") || c.Scope == api.PeerScope {
		return fmt.Errorf("--scope must be one of %s", strings.Join(api.Scopes, ", "))
	}
	if strings.TrimSpace(c.Name) == "" || len(c.Name) > 64 || strings.ContainsAny(c.Name, "\r\n\t") {
		return errors.New("--name is required (at most 64 characters, one line): it is the key's name in the audit log")
	}
	return nil
}

// budget is a reader that fails once its allowance is used up.
type budget struct {
	r    io.Reader
	left int
}

var errBudget = errors.New("request too large")

func (b *budget) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errBudget
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= n
	return n, err
}

// RunProxy serves requests from in until EOF, writing responses to out (R-SEC: scope enforced here, never trusting the client).
func RunProxy(ctx context.Context, cfg ProxyConfig, in io.Reader, out io.Writer) error { // R-SEC-34
	if err := cfg.Validate(); err != nil {
		return err
	}
	bud := &budget{r: in}
	br := bufio.NewReader(bud)
	h := cfg.Audit.Middleware("ssh:"+cfg.Name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handle(ctx, &cfg, w, r) }))
	for {
		bud.left = MaxHeader + br.Buffered()
		req, err := http.ReadRequest(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) && br.Buffered() == 0 {
				return nil
			}
			if errors.Is(err, errBudget) {
				_ = writeErr(out, http.StatusRequestHeaderFieldsTooLarge, "request headers are larger than 64 KiB")
				return errBudget
			}
			_ = writeErr(out, http.StatusBadRequest, "malformed HTTP request")
			return err
		}
		if code, msg := checkRequest(req); code != 0 {
			_ = writeErr(out, code, msg)
			return errors.New(msg) // framing is unreliable after a refused body: end the session
		}
		bud.left = int(req.ContentLength) + br.Buffered() + 4096
		body, err := io.ReadAll(req.Body)
		if err != nil {
			_ = writeErr(out, http.StatusBadRequest, "request body is incomplete")
			return err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		rec := &recorder{hdr: http.Header{}, code: 200}
		h.ServeHTTP(rec, req)
		resp := &http.Response{StatusCode: rec.code, Status: strconv.Itoa(rec.code) + " " + http.StatusText(rec.code), ProtoMajor: 1, ProtoMinor: 1,
			Header: rec.hdr, Body: io.NopCloser(bytes.NewReader(rec.buf.Bytes())), ContentLength: int64(rec.buf.Len())}
		if err := resp.Write(out); err != nil {
			return err
		}
	}
}

// checkRequest refuses what the proxy will not frame or forward; a non-zero code ends the session.
func checkRequest(r *http.Request) (int, string) {
	switch {
	case r.ContentLength < 0 || len(r.TransferEncoding) > 0:
		return http.StatusLengthRequired, "send a Content-Length (chunked bodies are not accepted)"
	case r.ContentLength > MaxBody:
		return http.StatusRequestEntityTooLarge, "request body is larger than 4 MiB"
	case r.Header.Get("Upgrade") != "":
		return http.StatusBadRequest, "protocol upgrades are not accepted"
	case r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/"):
		return http.StatusBadRequest, "the request target must be a path"
	case r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) && r.URL.Path != path.Clean(r.URL.Path)+"/":
		// the scope is decided on the path as sent; it must be the path the API routes on
		return http.StatusBadRequest, "the request path must be clean (no .. or encoded characters)"
	}
	return 0, ""
}

func handle(ctx context.Context, cfg *ProxyConfig, w http.ResponseWriter, r *http.Request) {
	need := api.NeedScope(r.Method, r.URL.Path)
	if !api.ScopeAllows(cfg.Scope, need) {
		writeJSON(w, http.StatusForbidden, fmt.Sprintf(`{"error":"this key's scope %s is not enough for %s %s (needs %s)"}`, cfg.Scope, r.Method, r.URL.Path, need))
		return
	}
	body, _ := io.ReadAll(r.Body)
	out, err := http.NewRequestWithContext(ctx, r.Method, "http://dmzd"+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad request"}`)
		return
	}
	for _, k := range forwardedHeaders {
		if v := r.Header.Get(k); v != "" {
			out.Header.Set(k, v)
		}
	}
	out.Header.Set(api.ScopeHeader, cfg.Scope) // R-SEC-39: the daemon refuses a plan that touches a protected key unless this is admin
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) { return cfg.Dial(c) }}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(out)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, `{"error":"cannot reach dmzd on the box (is dmzd serve running?)"}`)
		return
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil || len(b) > MaxResponse {
		writeJSON(w, http.StatusBadGateway, `{"error":"the answer of dmzd is larger than 16 MiB"}`)
		return
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, s string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, s+"\n")
}

func writeErr(out io.Writer, code int, msg string) error {
	body := fmt.Sprintf("{\"error\":%q}\n", msg)
	_, err := fmt.Fprintf(out, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", code, http.StatusText(code), len(body), body)
	return err
}

// recorder is an in-memory http.ResponseWriter.
type recorder struct {
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.hdr }
func (r *recorder) WriteHeader(c int)           { r.code = c }
func (r *recorder) Write(p []byte) (int, error) { return r.buf.Write(p) }
