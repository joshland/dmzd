// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// The secrets API (Q-SEC-4, docs/contracts/secret-write.md): a write-only `PUT /v1/secrets/{key}` and a presence check `GET /v1/secrets[/{key}]`. The value
// goes in and never comes out: no response, error, audit line or log holds it (R-SEC-42).

// MaxSecretBody is the largest request body of a secret write (R-API-10); MaxSecretValue the longest value.
const (
	MaxSecretBody  = 16 << 10
	MaxSecretValue = 4096
)

// SecretEntry is the presence of one secret (R-API-11): no content, exact size, hash, owner or mode.
type SecretEntry = secretfiles.Presence

// secretTransportOK reports whether the request came in over TLS or the root-only unix socket (R-SEC-43): a secret is never accepted in clear on a network
// connection. The unix socket has no peer address (the audit log calls it "unix").
func secretTransportOK(r *http.Request) bool {
	return r.TLS != nil || r.RemoteAddr == "" || r.RemoteAddr == "@"
}

func (s *Service) realSecretPath(logical string) string {
	if s.Root == "" {
		return logical
	}
	return filepath.Join(s.Root, logical)
}

// secretDoc is the configuration on disk as the secret walk wants it; an absent or unparsable file is an empty document (the Table defaults still resolve).
func (s *Service) secretDoc() any {
	if b, err := config.ReadFile(s.configPath()); err == nil {
		if v, err := config.Parse(b); err == nil && v != nil {
			return v
		}
	}
	return config.NewMap()
}

func (s *Service) secretEntry(ref secretfiles.Ref) SecretEntry {
	return secretfiles.PresenceOf(ref, s.realSecretPath(ref.Path))
}

// SecretsPresence is the answer of GET /v1/secrets: one entry per secret file the configuration references.
func (s *Service) SecretsPresence() []SecretEntry {
	out := []SecretEntry{}
	for _, ref := range secretfiles.Needed(s.secretDoc()) {
		out = append(out, s.secretEntry(ref))
	}
	return out
}

func secretRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"secrets": s.SecretsPresence()})
	})
	mux.HandleFunc("GET /v1/secrets/{key}", func(w http.ResponseWriter, r *http.Request) {
		ref, ok := secretfiles.Resolve(s.secretDoc(), r.PathValue("key"))
		if !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "the configuration references no secret with this key"})
			return
		}
		reply(w, 200, s.secretEntry(ref))
	})
	mux.HandleFunc("PUT /v1/secrets/{key}", func(w http.ResponseWriter, r *http.Request) {
		// TLS or the unix socket only, and the admin scope (apply on the provisioning listener, Q-SEC-8), whatever the listener's token check did (R-SEC-43)
		if !secretTransportOK(r) {
			reply(w, http.StatusForbidden, map[string]any{"error": "a secret is accepted only over TLS or the root-only unix socket"})
			return
		}
		if need := secretWriteScope(r.Context()); !allows(ScopeOf(r.Context()), need) {
			reply(w, http.StatusForbidden, map[string]any{"error": "writing a secret needs the " + need + " scope", "scope": ScopeOf(r.Context()), "needs": need})
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, MaxSecretBody+1))
		if len(raw) > MaxSecretBody {
			reply(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "the request is larger than the secret limit", "limit": MaxSecretBody})
			return
		}
		var req struct {
			Value *string `json:"value"`
			Force bool    `json:"force"`
		}
		// the parser's own message is never returned: it may quote the body
		if err := json.Unmarshal(raw, &req); err != nil || req.Value == nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": `the body must be JSON {"value": text, "force": bool}`})
			return
		}
		value := strings.TrimSuffix(*req.Value, "\n")
		*req.Value = ""
		switch {
		case value == "":
			reply(w, http.StatusBadRequest, map[string]any{"error": "the value is empty"})
			return
		case len(value) > MaxSecretValue:
			reply(w, http.StatusBadRequest, map[string]any{"error": "the value is longer than the limit", "limit": MaxSecretValue})
			return
		case strings.ContainsAny(value, "\r\n\x00"):
			reply(w, http.StatusBadRequest, map[string]any{"error": "the value must be one line without control characters"})
			return
		}
		ref, ok := secretfiles.Resolve(s.secretDoc(), r.PathValue("key"))
		if !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "the configuration references no secret with this key"})
			return
		}
		if why := secretfiles.Confine(ref.Pattern, ref.Path); why != "" {
			reply(w, http.StatusForbidden, map[string]any{"error": ref.Key + " " + why})
			return
		}
		if why := secretfiles.CheckValue(ref.Pattern, []byte(value)); why != "" { // R-SEC-59
			reply(w, http.StatusBadRequest, map[string]any{"error": ref.Key + ": " + why})
			return
		}
		real := s.realSecretPath(ref.Path)
		_, statErr := os.Lstat(real)
		err := secretfiles.Write(ref.Pattern, ref.Path, real, []byte(value), req.Force)
		switch {
		case errors.Is(err, secretfiles.ErrExists):
			reply(w, http.StatusConflict, map[string]any{"error": ref.Key + ": a value is already set; nothing changed (force replaces it)"})
		case err != nil:
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		default:
			e := s.secretEntry(ref)
			reply(w, 200, map[string]any{"key": e.Key, "path": e.Path, "set": e.Set, "size_class": e.SizeClass, "mtime": e.MTime, "replaced": statErr == nil})
		}
	})
}
