// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	keyA = "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="
	keyB = "sNXOX2h4cdTv2Tz4GgoC+k9VQYC5oPqXOIBqR1Pr1Tc="
	keyC = "3Vq1c0XeZfG8TuhPpJcoNQ2L7dDk6RbSAwvUm9Hn5Eg="
)

// haNode writes a node document (node-a is the primary, node-b the backup) with two site tunnels below a temporary DMZ_ROOT and returns the service.
func haNode(t *testing.T, example string) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("DMZ_ROOT", root)
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "vip-ha", example))
	if err != nil {
		t.Fatal(err)
	}
	tun := "\nvpn:\n  remote:\n    transit: 10.99.255.0/30\n    tunnels:\n      - name: s2s-a\n        listen_port: 51841\n        address: 172.31.11.1/30\n      - name: s2s-b\n        listen_port: 51842\n        address: 172.31.12.1/30\n"
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, append(b, tun...), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Service{ConfigPath: cfg}, root
}

func putKeys(t *testing.T, root, tunnel, priv, pub string) {
	t.Helper()
	dir := filepath.Join(root, "etc/dmz/wg", tunnel)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "private.key"), []byte(priv+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "public.key"), []byte(pub+"\n"), 0o644)
}

func readKey(root, tunnel, file string) string {
	b, _ := os.ReadFile(filepath.Join(root, "etc/dmz/wg", tunnel, file))
	return strings.TrimSpace(string(b))
}

// peerServing is a pinned TLS stand-in for the primary: it answers GET /v1/keys/tunnels with the given keys and counts the POST /v1/keys/sync it gets.
func peerServing(t *testing.T, keys TunnelKeys) (*PeerClient, *atomic.Int32) {
	t.Helper()
	var posts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/keys/tunnels":
			_ = json.NewEncoder(w).Encode(keys)
		case r.Method == "POST" && r.URL.Path == "/v1/keys/sync":
			posts.Add(1)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	return &PeerClient{BaseURL: srv.URL, Token: "t", CertSHA256: hex.EncodeToString(sum[:])}, &posts
}

// TestTunnelKeys_RHA21_ServedByAnHANodeOnly: the primary serves the key pairs it has (a tunnel without a key file has no entry); a node that is not HA serves nothing.
func TestTunnelKeys_RHA21_ServedByAnHANodeOnly(t *testing.T) {
	s, root := haNode(t, "node-a.yml")
	putKeys(t, root, "s2s-a", keyA, keyB)
	out, err := s.TunnelKeysOut()
	if err != nil || len(out.Tunnels) != 1 || out.Tunnels[0].Name != "s2s-a" || out.Tunnels[0].Private != keyA || out.Tunnels[0].Public != keyB {
		t.Fatalf("%+v %v", out, err)
	}
	solo, _ := newService(t)
	if _, err := solo.TunnelKeysOut(); err == nil {
		t.Fatal("a node that is not HA serves tunnel keys")
	}
}

// TestTunnelKeys_RHA21_BackupAdoptsAndNeverOverwrites: a backup with no key takes the primary's (private 0600, public 0644); an equal key is unchanged; a different key is a conflict and stays;
// a tunnel the document lacks and a malformed key are skipped; the primary does not pull.
func TestTunnelKeys_RHA21_BackupAdoptsAndNeverOverwrites(t *testing.T) {
	s, root := haNode(t, "node-b.yml")
	pc, _ := peerServing(t, TunnelKeys{Tunnels: []TunnelKey{
		{Name: "s2s-a", Namespace: "remote", Private: keyA, Public: keyB},
		{Name: "s2s-b", Namespace: "remote", Private: keyB, Public: keyC},
		{Name: "elsewhere", Namespace: "remote", Private: keyC, Public: keyA},
		{Name: "bad", Namespace: "remote", Private: "not a key", Public: keyA},
	}})
	s.PeerOverride = pc
	putKeys(t, root, "s2s-b", keyC, keyA) // this node holds ANOTHER key for s2s-b
	res, err := s.PullTunnelKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Written) != 1 || res.Written[0] != "s2s-a" || len(res.Conflicts) != 1 || res.Conflicts[0] != "s2s-b" || len(res.Skipped) != 2 {
		t.Fatalf("%+v", res)
	}
	if readKey(root, "s2s-a", "private.key") != keyA || readKey(root, "s2s-a", "public.key") != keyB {
		t.Fatal("s2s-a was not adopted")
	}
	st, _ := os.Stat(filepath.Join(root, "etc/dmz/wg/s2s-a/private.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("the private key is mode %v", st.Mode().Perm())
	}
	if readKey(root, "s2s-b", "private.key") != keyC {
		t.Fatal("a different key of this node was overwritten")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/dmz/wg/elsewhere")); err == nil {
		t.Fatal("a tunnel of the peer's, not in this document, was written")
	}
	again, err := s.PullTunnelKeys(t.Context())
	if err != nil || len(again.Written) != 0 || len(again.Unchanged) != 1 || again.Unchanged[0] != "s2s-a" {
		t.Fatalf("second pull: %+v %v", again, err)
	}
	p, _ := haNode(t, "node-a.yml")
	p.PeerOverride = pc
	if _, err := p.PullTunnelKeys(t.Context()); err == nil {
		t.Fatal("the primary pulled")
	}
}

// TestTunnelKeys_RHA21_PrivateKeysNeedApplyScope: the call that serves private keys, and the one that asks for a pull, need the apply scope.
func TestTunnelKeys_RHA21_PrivateKeysNeedApplyScope(t *testing.T) {
	for _, c := range []struct {
		scope, path string
		want        bool
	}{{"read", "/v1/keys/tunnels", false}, {"plan", "/v1/keys/tunnels", false}, {"events", "/v1/keys/tunnels", false}, {"apply", "/v1/keys/tunnels", true},
		{"admin", "/v1/keys/sync", true}, {"read", "/v1/keys/sync", false}, {"read", "/v1/keys/public", true}} {
		method := "GET"
		if c.path == "/v1/keys/sync" {
			method = "POST"
		}
		if got := ScopeAllows(c.scope, NeedScope(method, c.path)); got != c.want {
			t.Errorf("scope %q %s: allowed %v, want %v", c.scope, c.path, got, c.want)
		}
	}
}

// TestTunnelKeys_RHA21_PrimaryNotifiesAfterAChange: NotifyPeerKeys posts to the peer on the primary and does nothing on the backup.
func TestTunnelKeys_RHA21_PrimaryNotifiesAfterAChange(t *testing.T) {
	a, _ := haNode(t, "node-a.yml")
	pc, posts := peerServing(t, TunnelKeys{})
	a.PeerOverride = pc
	a.NotifyPeerKeys(t.Context())
	if posts.Load() != 1 {
		t.Fatalf("the primary posted %d times", posts.Load())
	}
	b, _ := haNode(t, "node-b.yml")
	b.PeerOverride = pc
	b.NotifyPeerKeys(t.Context())
	if posts.Load() != 1 {
		t.Fatal("the backup notified its peer")
	}
}

// TestTunnelKeys_RHA21_SyncEndpointReportsAConflict: POST /v1/keys/sync is a 409 naming the tunnel when this node holds a different key, and nothing is overwritten.
func TestTunnelKeys_RHA21_SyncEndpointReportsAConflict(t *testing.T) {
	s, root := haNode(t, "node-b.yml")
	pc, _ := peerServing(t, TunnelKeys{Tunnels: []TunnelKey{{Name: "s2s-a", Namespace: "remote", Private: keyA, Public: keyB}}})
	s.PeerOverride = pc
	putKeys(t, root, "s2s-a", keyC, keyA)
	code, out := call(t, Handler(s), "POST", "/v1/keys/sync", "{}")
	if code != http.StatusConflict || !strings.Contains(out["error"].(string), "s2s-a") {
		t.Fatalf("%d %v", code, out)
	}
	if readKey(root, "s2s-a", "private.key") != keyC {
		t.Fatal("overwritten")
	}
}
