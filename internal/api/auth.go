// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// API tokens with scopes (PLATFORM-SPEC 12): `read` < `plan` < `apply` < `admin`; a higher scope includes the lower ones. Only the SHA-256 of a token is stored
// (/etc/dmz/api-tokens.json, mode 0600); the token itself is shown once, at creation. The unix socket needs no token: it is root-only.

// Scopes in order of power.
var Scopes = []string{"read", "plan", "apply", "admin"}

// EventsScope is the narrow scope of an external DHCP server's hook (Q-DNS-6): it may post lease events (POST /v1/dns/events) and nothing else. It is not on
// the ladder above; a token of `apply` scope or higher may post events too (the HA peer uses its own token).
const EventsScope = "events"

// allows reports whether a token of scope have may make a request that needs scope need.
func allows(have, need string) bool {
	if need == EventsScope {
		return have == EventsScope || scopeRank(have) >= scopeRank("apply")
	}
	return scopeRank(have) >= 0 && scopeRank(have) >= scopeRank(need)
}

func scopeRank(s string) int {
	for i, x := range Scopes {
		if x == s {
			return i
		}
	}
	return -1
}

// Token is a stored token (without the secret).
type Token struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Scope   string    `json:"scope"`
	Hash    string    `json:"hash"` // hex sha256 of the token
	Created time.Time `json:"created"`
}

// Tokens is the token file.
type Tokens struct {
	Path string
	mu   sync.Mutex
}

func (t *Tokens) load() ([]Token, error) {
	b, err := os.ReadFile(t.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l []Token
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", t.Path, err)
	}
	return l, nil
}

func (t *Tokens) save(l []Token) error {
	b, _ := json.MarshalIndent(l, "", "  ")
	tmp := t.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.Path)
}

func hashToken(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

// Create adds a token of the given scope and returns the secret (shown once).
func (t *Tokens) Create(name, scope string) (string, Token, error) {
	if scopeRank(scope) < 0 && scope != EventsScope {
		return "", Token{}, fmt.Errorf("scope must be one of %s, %s", strings.Join(Scopes, ", "), EventsScope)
	}
	if strings.TrimSpace(name) == "" {
		return "", Token{}, errors.New("a token needs a name")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	l, err := t.load()
	if err != nil {
		return "", Token{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Token{}, err
	}
	idb := make([]byte, 4)
	_, _ = rand.Read(idb)
	secret := "dmzt_" + base64.RawURLEncoding.EncodeToString(raw)
	tk := Token{ID: hex.EncodeToString(idb), Name: name, Scope: scope, Hash: hashToken(secret), Created: time.Now().UTC()}
	return secret, tk, t.save(append(l, tk))
}

// List returns the tokens (hashes included: the file is root-only, the API never returns them).
func (t *Tokens) List() ([]Token, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.load()
}

// Revoke removes a token by id.
func (t *Tokens) Revoke(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	l, err := t.load()
	if err != nil {
		return err
	}
	out := l[:0]
	found := false
	for _, k := range l {
		if k.ID == id {
			found = true
			continue
		}
		out = append(out, k)
	}
	if !found {
		return fmt.Errorf("no token %q", id)
	}
	return t.save(out)
}

// Lookup finds the token for a secret (constant-time compare of the hashes).
func (t *Tokens) Lookup(secret string) (Token, bool) {
	l, err := t.List()
	if err != nil {
		return Token{}, false
	}
	h := hashToken(secret)
	for _, k := range l {
		if subtle.ConstantTimeCompare([]byte(k.Hash), []byte(h)) == 1 {
			return k, true
		}
	}
	return Token{}, false
}

// needScope is the scope a request needs.
func needScope(method, path string) string {
	switch {
	case path == "/v1/dns/events":
		return EventsScope
	case path == "/v1/keys/tunnels" || path == "/v1/keys/sync": // the first serves PRIVATE tunnel keys: apply scope, over the pinned overlay (Q-HA-8)
		return "apply"
	case path == "/v1/dns/forward": // this node's names daemon, over the root-only unix socket, asks for its events to go to the peer
		return "apply"
	case path == "/v1/alerts/ack":
		return "apply"
	case path == "/v1/sync/apply" || path == "/v1/sync/push":
		return "apply"
	case path == "/v1/sync/plan":
		return "plan"
	case path == "/v1/apply" || path == "/v1/confirm" || path == "/v1/rollback":
		return "apply"
	case path == "/v1/plan" || path == "/v1/validate":
		return "plan"
	case strings.HasPrefix(path, "/v1/tokens") || strings.HasPrefix(path, "/v1/audit"):
		return "admin"
	}
	return "read"
}

type actorKey struct{}

// RequireToken wraps a handler with bearer-token authentication and scope checks. The actor (token name and id) is passed on in the request context for the audit log.
func RequireToken(tokens *Tokens, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/ui/") { // the page itself holds nothing; its API calls carry the token
			next.ServeHTTP(w, r)
			return
		}
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			setActor(r, "unauthenticated")
			w.Header().Set("WWW-Authenticate", `Bearer realm="dmzd"`)
			http.Error(w, `{"error":"a bearer token is required"}`, http.StatusUnauthorized)
			return
		}
		tk, found := tokens.Lookup(secret)
		if !found {
			setActor(r, "unknown token")
			http.Error(w, `{"error":"unknown token"}`, http.StatusUnauthorized)
			return
		}
		setActor(r, "token:"+tk.Name+"("+tk.ID+")")
		if !allows(tk.Scope, needScope(r.Method, r.URL.Path)) {
			http.Error(w, `{"error":"the token's scope `+tk.Scope+` is not enough for this request"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NeedScope is the scope a request needs; the SSH proxy (internal/remote) enforces a key's scope with this same table (Q-REMOTE-1).
func NeedScope(method, path string) string { return needScope(method, path) }

// ScopeAllows reports whether a caller of scope have may make a request that needs scope need. An unknown scope allows nothing.
func ScopeAllows(have, need string) bool { return allows(have, need) }
