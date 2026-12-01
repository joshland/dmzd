// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/seal"
)

func sealedTokenAnswer(t *testing.T, senderPriv, recipientPub string, issued time.Time, list []Token) TokensAnswer {
	t.Helper()
	plain, _ := json.Marshal(sealedTokens{Issued: issued.Unix(), Tokens: list})
	blob, err := seal.Seal(senderPriv, recipientPub, plain, []byte(tokenSealContext))
	if err != nil {
		t.Fatal(err)
	}
	return TokensAnswer{Tokens: []Token{}, Sealed: base64.StdEncoding.EncodeToString(blob)}
}

// servingBoth is a peer that serves no tunnel keys (an empty answer) and the given tokens.
func servingBoth(t *testing.T, ans TokensAnswer) *PeerClient {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/keys/tunnels":
			_ = json.NewEncoder(w).Encode(TunnelKeys{Tunnels: []TunnelKey{}})
		case "/v1/keys/tokens":
			_ = json.NewEncoder(w).Encode(ans)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	return &PeerClient{BaseURL: srv.URL, Token: "t", CertSHA256: hex.EncodeToString(sum[:])}
}

func tok(id, scope string) Token {
	return Token{ID: id, Name: "n-" + id, Scope: scope, Hash: strings.Repeat(id, 16), Created: time.Unix(1700000000, 0).UTC()}
}

// R-API-23: Replace makes the replicated tokens exactly the incoming set, never touches a local token, skips a duplicate of a local one, refuses a
// scope that is not common, and does not rewrite an unchanged file.
func TestTokens_RAPI23_ReplaceKeepsLocalAndFollowsThePeer(t *testing.T) {
	tk := &Tokens{Path: filepath.Join(t.TempDir(), "tokens.json")}
	_, local, err := tk.Create("mine", "read")
	if err != nil {
		t.Fatal(err)
	}
	_, peerTok, _ := tk.Create("peer-token", PeerScope) // stays local, whatever comes in
	in := []Token{tok("aa", "read"), tok("bb", "apply"), tok("cc", PeerScope), tok("dd", EventsScope), {ID: local.ID, Name: "dup", Scope: "admin", Hash: "x"}}
	res, err := tk.Replace(in)
	if err != nil || len(res.Added) != 2 || res.Added[0] != "aa" || res.Added[1] != "bb" || len(res.Removed) != 0 {
		t.Fatalf("first pull: %+v %v", res, err)
	}
	st1, _ := os.Stat(tk.Path)
	time.Sleep(10 * time.Millisecond)
	if res, _ = tk.Replace(in); len(res.Added) != 0 || res.Kept != 2 {
		t.Fatalf("second pull must change nothing: %+v", res)
	}
	if st2, _ := os.Stat(tk.Path); !st2.ModTime().Equal(st1.ModTime()) {
		t.Error("an unchanged pull rewrote the file")
	}
	// the primary revoked bb and made a new one
	if res, _ = tk.Replace([]Token{tok("aa", "read"), tok("ee", "admin")}); len(res.Removed) != 1 || res.Removed[0] != "bb" || len(res.Added) != 1 || res.Added[0] != "ee" {
		t.Fatalf("revocation: %+v", res)
	}
	all, _ := tk.List()
	ids := map[string]bool{}
	for _, k := range all {
		ids[k.ID] = true
		if k.ID == "cc" || k.ID == "dd" {
			t.Errorf("a token of a scope that stays on its node was replicated: %+v", k)
		}
	}
	for _, want := range []string{local.ID, peerTok.ID, "aa", "ee"} {
		if !ids[want] {
			t.Errorf("token %s is gone: %v", want, ids)
		}
	}
	if ids["bb"] {
		t.Error("a revoked token is still held")
	}
}

// R-API-23: the primary serves only its common-scope tokens, sealed to the paired backup; the backup takes them with its key pull and a token of the
// primary then works on the backup. Plaintext from a paired primary, another sender and an old blob are refused and change nothing.
func TestTokens_RAPI23_BackupPullsThePrimarysTokensSealed(t *testing.T) {
	bPriv, bPub := pairKeys(t)
	pPriv, pPub := pairKeys(t)
	mPriv, _ := pairKeys(t)
	primary, proot := haNode(t, "node-a.yml")
	ptk := primary.tokens()
	secret, made, err := ptk.Create("prometheus", "read")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = ptk.Create("peer-only", PeerScope)
	pairNode(t, proot, pPriv, bPub)
	out, err := primary.TokensOut()
	if err != nil || out.Sealed == "" || len(out.Tokens) != 0 {
		t.Fatalf("a paired primary must seal: %+v %v", out, err)
	}
	served, _ := ptk.Common()
	if len(served) != 1 || served[0].ID != made.ID {
		t.Fatalf("the common tokens: %+v", served)
	}
	cases := []struct {
		name string
		ans  TokensAnswer
		want string
	}{
		{"sealed by the pinned primary", *out, ""},
		{"plaintext although paired", TokensAnswer{Tokens: served}, "unsealed"},
		{"another sender", sealedTokenAnswer(t, mPriv, bPub, time.Now(), served), "not from the paired node"},
		{"a replay", sealedTokenAnswer(t, pPriv, bPub, time.Now().Add(-time.Hour), served), "made"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, root := haNode(t, "node-b.yml")
			pairNode(t, root, bPriv, pPub)
			s.PeerOverride = servingBoth(t, c.ans)
			res, err := s.PullTunnelKeys(t.Context())
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want %q, got %v", c.want, err)
				}
				if l, _ := s.tokens().List(); len(l) != 0 {
					t.Fatalf("a refused answer wrote tokens: %+v", l)
				}
				return
			}
			if err != nil || res.Tokens == nil || len(res.Tokens.Added) != 1 {
				t.Fatalf("not taken: %+v %v", res, err)
			}
			if k, ok := s.tokens().Lookup(secret); !ok || k.Scope != "read" || !k.Replicated {
				t.Fatalf("the primary's token does not work on the backup: %+v %v", k, ok)
			}
		})
	}
}

// R-API-23: a node that is not HA serves no tokens; the primary does not pull.
func TestTokens_RAPI23_OnlyAnHANodeServes(t *testing.T) {
	solo, _ := newService(t)
	if _, err := solo.TokensOut(); err == nil {
		t.Fatal("a node that is not HA serves tokens")
	}
	if needScope("GET", "/v1/keys/tokens") != PeerScope || needScope("POST", "/v1/keys/notify") != "admin" {
		t.Error("the token route is for the peer scope, the notify for admin")
	}
}

// R-API-23: a peer of the build before the token replication answers 404 on /v1/keys/tokens (the N-1 window, R-HA-31): the pull takes no tokens and
// fails nothing, and the tunnel keys are pulled as before.
func TestTokens_RAPI23_OlderPeerWithoutTheRouteIsNotAnError(t *testing.T) {
	s, root := haNode(t, "node-b.yml")
	pc, _ := peerServing(t, TunnelKeys{Tunnels: oneKey}) // serves the keys and nothing else: 404 for the tokens
	s.PeerOverride = pc
	res, err := s.PullTunnelKeys(t.Context())
	if err != nil || res.Tokens != nil || len(res.Written) != 1 || readKey(root, "s2s-a", "private.key") != keyA {
		t.Fatalf("%+v %v", res, err)
	}
}
