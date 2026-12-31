// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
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
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// API tokens with scopes (R-API-2): `read` < `plan` < `apply` < `admin`; a higher scope includes the lower ones. Only the SHA-256 of a token is stored
// (/etc/dmz/api-tokens.json, mode 0600); the token itself is shown once, at creation. The unix socket needs no token: it is root-only.

// Scopes in order of power.
var Scopes = []string{"read", "plan", "apply", "admin"}

// EventsScope is the narrow scope of an external DHCP server's hook (Q-DNS-6): it may post lease events (POST /v1/dns/events) and nothing else. It is not on
// the ladder above; a token of `apply` scope or higher may post events too (the HA peer uses its own token).
const EventsScope = "events"

// PeerScope is the scope of the token a node holds for its HA peer (Q-SEC-2, R-SEC-40): it can do what `apply` can, and it alone (with `admin`) may fetch key
// material (GET /v1/keys/tunnels, POST /v1/keys/sync). It is not on the ladder: an `apply` token no longer reaches the key export. A plan that touches a
// protected key still needs `admin` (R-SEC-39).
const PeerScope = "peer"

// CaptureScope is the narrow scope of a targeted packet capture (R-AI-13, Q-AI-2): it may call POST /v1/capture and nothing else. It is not on the ladder
// (a capture sees other people's traffic, so `plan` and `apply` do not include it); `admin` may use it. Its tokens are common to an HA pair (R-API-23).
const CaptureScope = "capture"

// allows reports whether a token of scope have may make a request that needs scope need.
func allows(have, need string) bool {
	switch need {
	case EventsScope:
		return have == EventsScope || effRank(have) >= scopeRank("apply")
	case CaptureScope:
		return have == CaptureScope || scopeRank(have) >= scopeRank("admin")
	case PeerScope:
		return have == PeerScope || scopeRank(have) >= scopeRank("admin")
	}
	return effRank(have) >= 0 && effRank(have) >= scopeRank(need)
}

// effRank is the rank of a scope on the ladder; the peer scope counts as apply for every request that does not need the peer scope itself.
func effRank(s string) int {
	if s == PeerScope {
		return scopeRank("apply")
	}
	return scopeRank(s)
}

type scopeKey struct{}

// ScopeOf is the scope the caller of a request has: the token's (network listener), the key's (SSH proxy, passed in ScopeHeader on the unix socket), or admin
// for a caller on the root-only unix socket that names none (root).
func ScopeOf(ctx context.Context) string {
	if s, ok := ctx.Value(scopeKey{}).(string); ok {
		return s
	}
	return "admin"
}

type localRootKey struct{}

type provisioningKey struct{}

// markProvisioning marks every request of the provisioning listener (R-SEC-48), outside the token check, so the check can admit the one thing Q-SEC-8
// adds to the webbs token's apply scope there: writing a secret the configuration references.
func markProvisioning(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), provisioningKey{}, true)))
	})
}

// Provisioning reports whether the request came in on the provisioning listener (R-SEC-48).
func Provisioning(ctx context.Context) bool {
	v, _ := ctx.Value(provisioningKey{}).(bool)
	return v
}

// secretWriteScope is the scope a secret write needs (Q-SEC-4: admin), and on the provisioning listener apply, the webbs token's scope (Q-SEC-8 A: the
// page takes the secrets during first setup; nothing else of admin is opened, and the handler still refuses a key the configuration does not reference).
func secretWriteScope(ctx context.Context) string {
	if Provisioning(ctx) {
		return "apply"
	}
	return "admin"
}

// LocalRoot reports whether the call came from root on the box over the unix socket, without the SSH proxy's scope header (R-CFG-60).
func LocalRoot(ctx context.Context) bool {
	v, _ := ctx.Value(localRootKey{}).(bool)
	return v
}

// AsLocalRoot marks every request it passes as root on the box (R-SEC-48): only the provisioning listener wraps it, whose own token file holds the one
// token `dmzctl provision start` (root) minted for the webbs unit, so the two-file save may write node.yml (R-CFG-60, R-WEB-73).
func AsLocalRoot(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), localRootKey{}, true)))
	})
}

// ScopeHeader is how the SSH proxy tells the daemon, on the root-only unix socket, the scope of the key the call came in with (R-SEC-39). It is read only by
// TrustScopeHeader, which only the unix-socket server wraps; the network listener takes the scope from the token and ignores the header.
const ScopeHeader = "X-Dmz-Scope"

// TrustScopeHeader puts the scope named in ScopeHeader into the request context. An unknown value is the least scope, read.
func TrustScopeHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(ScopeHeader) == "" { // root on the box itself (dmzctl), not the SSH proxy: R-CFG-60 lets it write node.yml
			r = r.WithContext(context.WithValue(r.Context(), localRootKey{}, true))
		}
		if v := r.Header.Get(ScopeHeader); v != "" {
			if scopeRank(v) < 0 && v != PeerScope && v != EventsScope && v != CaptureScope {
				v = "read"
			}
			r = r.WithContext(context.WithValue(r.Context(), scopeKey{}, v))
		}
		next.ServeHTTP(w, r)
	})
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
	// Replicated marks a token this node took from its HA peer (R-API-23): the peer owns it, a pull replaces the set, and revoking it here is undone by
	// the next pull (revoke it on the primary).
	Replicated bool `json:"replicated,omitempty"`
}

// CommonScope reports whether tokens of the scope belong to the pair as a whole (R-API-23, owner 2026-11-30: API, Prometheus and dmz-mcp tokens work on
// every node of the stack). The peer scope is a node's credential for its peer, and the events scope belongs to the node's own Kea hook: both stay on
// their node.
func CommonScope(scope string) bool { return scopeRank(scope) >= 0 || scope == CaptureScope }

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
	if err := os.MkdirAll(filepath.Dir(t.Path), 0o755); err != nil {
		return err
	}
	tmp := t.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.Path)
}

func hashToken(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

// Create adds a token of the given scope and returns the secret (shown once).
func (t *Tokens) Create(name, scope string) (string, Token, error) {
	if scopeRank(scope) < 0 && scope != EventsScope && scope != PeerScope && scope != CaptureScope {
		return "", Token{}, fmt.Errorf("scope must be one of %s, %s", strings.Join(Scopes, ", "), EventsScope+", "+PeerScope+", "+CaptureScope)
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

// Common returns the tokens of the common scopes (R-API-23): what the primary serves to its peer.
func (t *Tokens) Common() ([]Token, error) {
	l, err := t.List()
	if err != nil {
		return nil, err
	}
	var out []Token
	for _, k := range l {
		if CommonScope(k.Scope) {
			out = append(out, k)
		}
	}
	return out, nil
}

// TokenSyncResult says what a replication did to the token file.
type TokenSyncResult struct {
	Added   []string `json:"added,omitempty"`   // token ids taken from the peer
	Removed []string `json:"removed,omitempty"` // token ids the peer no longer has
	Kept    int      `json:"kept"`              // replicated tokens already equal
}

// Replace makes the replicated tokens of this file exactly in: tokens made here (not replicated) are never touched, and an incoming token whose id or
// hash is already held as a local token is skipped (the local one stays). Tokens of a scope that is not common are refused whatever the peer sends.
func (t *Tokens) Replace(in []Token) (*TokenSyncResult, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	l, err := t.load()
	if err != nil {
		return nil, err
	}
	res := &TokenSyncResult{}
	var local []Token
	have := map[string]Token{} // the replicated tokens held now, by id
	taken := map[string]bool{} // ids and hashes of the local tokens
	for _, k := range l {
		if k.Replicated {
			have[k.ID] = k
			continue
		}
		local = append(local, k)
		taken[k.ID], taken[k.Hash] = true, true
	}
	out := local
	for _, k := range in {
		if !CommonScope(k.Scope) || k.ID == "" || k.Hash == "" || taken[k.ID] || taken[k.Hash] {
			continue
		}
		k.Replicated = true
		if old, ok := have[k.ID]; ok && old == k {
			res.Kept++
		} else {
			res.Added = append(res.Added, k.ID)
		}
		delete(have, k.ID)
		out = append(out, k)
	}
	for id := range have {
		res.Removed = append(res.Removed, id)
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	if len(res.Added) == 0 && len(res.Removed) == 0 {
		return res, nil // nothing changed: the file is not rewritten
	}
	return res, t.save(out)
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
	case path == "/v1/capture": // R-AI-13
		return CaptureScope
	case path == "/v1/keys/notify":
		return "admin"
	case path == PeerVIPPlanPath || path == PeerVIPApplyPath: // R-API-30: only the pair node asks
		return PeerScope
	case path == "/v1/keys/tunnels" || path == "/v1/keys/tokens" || path == "/v1/keys/sync": // the first serves PRIVATE tunnel keys: peer scope only (Q-SEC-2), over the pinned overlay (Q-HA-8)
		return PeerScope
	case path == "/v1/dns/forward": // this node's names daemon, over the root-only unix socket, asks for its events to go to the peer
		return "apply"
	case path == "/v1/secrets" || strings.HasPrefix(path, "/v1/secrets/"): // Q-SEC-4: a write is admin, the presence check is apply
		if method == "GET" {
			return "apply"
		}
		return "admin"
	case rootOnlyPath(path): // never served on a network listener at all (R-API-13); admin here only as a second belt
		return "admin"
	case path == "/v1/alerts/ack":
		return "apply"
	case path == MigrationsApplyPath: // R-MIG-28: the steps rewrite node.yml as well as dmzd.yml
		return "admin"
	case path == "/v1/sync/apply" || path == "/v1/sync/push":
		return "apply"
	case path == "/v1/sync/plan":
		return "plan"
	case path == "/v1/apply" || path == "/v1/confirm" || path == "/v1/rollback":
		return "apply"
	case path == "/v1/plan" || path == "/v1/validate" || path == HomePlanPath || path == VPNClientPath || path == FwEditPath || path == FwExpandPath || (path == VPNSitePath && method == "POST"): // R-API-26, R-API-31, R-API-32, R-FW-60: a review needs what a plan needs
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
		r = r.WithContext(context.WithValue(r.Context(), scopeKey{}, tk.Scope))
		need := needScope(r.Method, r.URL.Path)
		if r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/v1/secrets/") {
			need = secretWriteScope(r.Context()) // Q-SEC-8
		}
		if !allows(tk.Scope, need) {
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
