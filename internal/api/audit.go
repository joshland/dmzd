// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// The audit log (R-SEC-37): one JSON line for every request that plans, applies, confirms or rolls back: the time, the actor, the call, the status
// and the hash of the document that came with it.

// setActor tells the audit middleware who is calling (the token check runs inside it and also reports who was refused).
func setActor(r *http.Request, actor string) {
	if h, ok := r.Context().Value(actorKey{}).(*string); ok {
		*h = actor
	}
}

type auditExtraKey struct{}

// auditFields adds fields to the audit line of the request being served (the capture route records its filter and counts, R-AI-13).
func auditFields(r *http.Request, f map[string]any) {
	if m, ok := r.Context().Value(auditExtraKey{}).(*map[string]any); ok {
		*m = f
	}
}

// Audit writes the lines to Path (append, mode 0600).
type Audit struct {
	Path string
	mu   sync.Mutex
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }

// unaudited are the read-only calls that are not recorded when they succeed: the page itself, the version, the API description and the metrics scrape (polled every
// few seconds, they change nothing and show nothing but numbers). Every other request is audited, whatever its path, so a new route is covered without being listed
// (R-SEC-37). A refusal (401, 403) is always recorded, these paths included.
var unaudited = map[string]bool{"GET /": true, "GET /v1/version": true, "GET /v1/openapi.json": true, "GET /metrics": true}

func isUnaudited(method, path string) bool {
	return strings.HasPrefix(path, "/ui/") && method == "GET" || unaudited[method+" "+path]
}

// keyExport are the routes that hand out or move key material: their lines carry level "alert" so that a log matcher or the alert engine can pick them out.
var keyExport = map[string]bool{"/v1/keys/tunnels": true, "/v1/keys/tokens": true, "/v1/keys/sync": true, "/v1/keys/public": true}

// isSecretWrite is a write of a secret value (Q-SEC-4): its audit line is at level alert and carries no body hash (R-SEC-42).
func isSecretWrite(method, path string) bool {
	return method != "GET" && strings.HasPrefix(path, "/v1/secrets/")
}

// Middleware records every request that is not in unaudited, and every refusal. actor is the actor of calls that carry none (the unix socket: "root").
func (a *Audit) Middleware(defaultActor string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1)) // LimitBody, outside this, has refused anything longer
		r.Body = io.NopCloser(bytes.NewReader(body))
		sw := &statusWriter{ResponseWriter: w, code: 200}
		var who string
		var extra map[string]any
		ctx := context.WithValue(context.WithValue(r.Context(), actorKey{}, &who), auditExtraKey{}, &extra)
		next.ServeHTTP(sw, r.WithContext(ctx))
		actor := who
		if actor == "" {
			actor = defaultActor
		}
		refused := sw.code == http.StatusUnauthorized || sw.code == http.StatusForbidden
		if isUnaudited(r.Method, r.URL.Path) && !refused {
			return
		}
		level := "info"
		switch {
		case keyExport[r.URL.Path]:
			level = "alert"
		case refused:
			level = "warn"
		}
		source := r.RemoteAddr
		if source == "" || source == "@" { // the unix socket has no peer address
			source = "unix"
		}
		fields := map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "actor": actor, "source": source, "level": level, "method": r.Method,
			"path": r.URL.Path, "status": sw.code}
		for k, v := range extra {
			fields[k] = v
		}
		switch {
		case isSecretWrite(r.Method, r.URL.Path):
			// R-SEC-42: no hash of the body either, a hash of a short secret is the secret to a guesser
			fields["level"] = "alert"
		case r.Method == "POST" && r.URL.Path == SessionPath:
			// R-SEC-52: a login body holds a password; the same reason as R-SEC-42, so no hash of it
		default:
			sum := sha256.Sum256(body)
			fields["body_sha256"] = hex.EncodeToString(sum[:])
		}
		line, _ := json.Marshal(fields)
		a.mu.Lock()
		defer a.mu.Unlock()
		if f, err := os.OpenFile(a.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	})
}
