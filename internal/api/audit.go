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
	"sync"
	"time"
)

// The audit log (PLATFORM-SPEC 12): one JSON line for every request that plans, applies, confirms or rolls back: the time, the actor, the call, the status
// and the hash of the document that came with it.

// setActor tells the audit middleware who is calling (the token check runs inside it and also reports who was refused).
func setActor(r *http.Request, actor string) {
	if h, ok := r.Context().Value(actorKey{}).(*string); ok {
		*h = actor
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

// audited are the calls that change something or read an actor-visible decision.
var audited = map[string]bool{"/v1/plan": true, "/v1/apply": true, "/v1/confirm": true, "/v1/rollback": true, "/v1/sync/plan": true, "/v1/sync/apply": true, "/v1/sync/push": true, "/v1/alerts/ack": true}

// Middleware records audited requests. actor is the actor of calls that carry none (the unix socket: "root").
func (a *Audit) Middleware(defaultActor string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !audited[r.URL.Path] || a == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1)) // LimitBody, outside this, has refused anything longer
		r.Body = io.NopCloser(bytes.NewReader(body))
		sw := &statusWriter{ResponseWriter: w, code: 200}
		var who string
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), actorKey{}, &who)))
		actor := who
		if actor == "" {
			actor = defaultActor
		}
		sum := sha256.Sum256(body)
		line, _ := json.Marshal(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "actor": actor, "method": r.Method, "path": r.URL.Path,
			"status": sw.code, "body_sha256": hex.EncodeToString(sum[:])})
		a.mu.Lock()
		defer a.mu.Unlock()
		if f, err := os.OpenFile(a.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	})
}
