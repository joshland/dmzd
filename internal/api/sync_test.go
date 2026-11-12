// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// two nodes: B serves its API over TLS with a token; A pushes its shared sections to B.
func twoNodes(t *testing.T) (a, b *Service, bCfg string) {
	t.Helper()
	a, _ = newService(t)
	var bConf string
	b, bConf = newService(t)
	a.Root = t.TempDir() // one scratch root for both nodes, as DMZ_ROOT was
	b.Root = a.Root
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	secret, _, _ := tk.Create("peer", "apply")
	srv := httptest.NewUnstartedServer(RequireToken(tk, Handler(b)))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	a.PeerOverride = &PeerClient{BaseURL: srv.URL, Token: secret, CertSHA256: hex.EncodeToString(sum[:])}
	return a, b, bConf
}

func edit(t *testing.T, path, from, to string) {
	t.Helper()
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), from) {
		t.Fatalf("%s lacks %q", path, from)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), from, to, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestPushSharedSections(t *testing.T) {
	a, _, bCfg := twoNodes(t)
	ctx := context.Background()
	edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
	edit(t, a.ConfigPath, "hostname: fw-a", "hostname: node-a") // not shared: must not travel

	st, err := a.SyncStatus(ctx)
	if err != nil || st.InSync {
		t.Fatalf("before the push the nodes differ: %+v %v", st, err)
	}
	res, err := a.Push(ctx, 1)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if !res.Changed {
		t.Error("the push changed nothing")
	}
	got, _ := os.ReadFile(bCfg)
	if !strings.Contains(string(got), "ssh") {
		t.Errorf("the shared section did not arrive:\n%s", got)
	}
	if strings.Contains(string(got), "node-a") || !strings.Contains(string(got), "fw-a") {
		t.Errorf("a per-node value travelled or was lost:\n%s", got)
	}
	if st, err := a.SyncStatus(ctx); err != nil || !st.InSync {
		t.Errorf("after the push the nodes should agree: %+v %v", st, err)
	}
	if res, err := a.Push(ctx, 1); err != nil || res.Changed {
		t.Errorf("a second push has nothing to do: %+v %v", res, err)
	}
}

func TestPushRefusedWithoutThePinnedCertificate(t *testing.T) {
	a, _, _ := twoNodes(t)
	a.PeerOverride.CertSHA256 = strings.Repeat("0", 64)
	if _, err := a.Push(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("a wrong pin must stop the push: %v", err)
	}
}

func TestSyncRefusesAnUnsharedSection(t *testing.T) {
	_, b, _ := twoNodes(t)
	if _, err := b.SyncPlan(context.Background(), SyncRequest{Sections: map[string]string{"wan": "mode: gateway\n"}}); err == nil {
		t.Error("the wan section is per node and must be refused")
	}
}
