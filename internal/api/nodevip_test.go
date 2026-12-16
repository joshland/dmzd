// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// nicsJSON is what `ip -j link show` answers on a node of the vip-ha example whose MACs end in d (node A 0, node B 1).
func nicsJSON(d string) string {
	return `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:` + d + `1"},{"ifname":"lan0","address":"aa:bb:cc:dd:ee:` + d + `2"},` +
		`{"ifname":"ha0","address":"aa:bb:cc:dd:ee:` + d + `3"}]`
}

// vipPair is the vip-ha example on two nodes: A's API answers the page (admin), B is A's peer over TLS with a peer token.
func vipPair(t *testing.T) (a, b *Service) {
	t.Helper()
	load := func(node, macDigit string) (*Service, string) {
		s, cfg := newService(t)
		s.Root = t.TempDir()
		run := &apply.FakeRunner{} // newService's runner, with the HA link's NIC
		run.On(`^systemctl is-enabled `, apply.Result{Stdout: "disabled\n", Code: 1})
		run.On(`^systemctl is-active `, apply.Result{Stdout: "inactive\n", Code: 3})
		run.On(`^nft list table inet dmz`, apply.Result{Code: 1})
		run.On(`^ip -d -j link show`, apply.Result{Stdout: "[]"})
		run.On(`^ip -j link show`, apply.Result{Stdout: nicsJSON(macDigit)})
		opt := apply.DefaultOptions()
		opt.ManagePackages, opt.ManageResolvConf = false, false
		s.Mgr = apply.NewManager(opt, apply.NewMemFS(), run, apply.RealClock{}, "test", nil)
		n, err1 := os.ReadFile("../../examples/vip-ha/" + node)
		sh, err2 := os.ReadFile("../../examples/vip-ha/dmzd.yml")
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		doc, err := config.Merge(n, sh)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, doc, 0o640); err != nil {
			t.Fatal(err)
		}
		return s, cfg
	}
	a, _ = load("node-a.yml", "0")
	b, _ = load("node-b.yml", "1")
	tk := &Tokens{Path: filepath.Join(t.TempDir(), "tokens.json")}
	secret, _, err := tk.Create("peer", PeerScope)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(RequireToken(tk, Handler(b)))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	a.PeerOverride = &PeerClient{BaseURL: srv.URL, Token: secret, CertSHA256: hex.EncodeToString(sum[:])}
	return a, b
}

func vipOf(t *testing.T, s *Service) string {
	t.Helper()
	b, err := config.ReadFile(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vipSection(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(v)
}

// R-API-30: a VIP change from the page is planned on the peer at the review, applied on both nodes (refused without peer_vip), confirmed on both, and
// rolled back on both.
func TestVIP_RAPI30_BothNodesOfThePair(t *testing.T) {
	a, b := vipPair(t)
	h := Handler(a)
	before := vipOf(t, b)
	review := func(vip string) (string, map[string]any) {
		_, home := call(t, h, "GET", HomePath, "")
		body, _ := json.Marshal(map[string]any{"base": home["base"], "sections": map[string]json.RawMessage{"ha.vip": json.RawMessage(vip)}})
		code, out := call(t, h, "POST", HomePlanPath, string(body))
		if code != 200 {
			t.Fatalf("review: %d %v", code, out)
		}
		return out["document"].(string), out
	}
	newVIP := strings.Replace(vipOf(t, a), "10.20.0.1/24", "10.20.0.5/24", 1)
	doc, out := review(newVIP)
	if out["peer_vip"] != true || out["peer_plan"] == nil {
		t.Fatalf("the review has no peer plan: %v", out)
	}
	applyBody := func(peer bool) string {
		b, _ := json.Marshal(map[string]any{"document": doc, "window_minutes": 1, "save": true, "node_writable": true, "peer_vip": peer})
		return string(b)
	}
	if code, out := call(t, h, "POST", "/v1/apply", applyBody(false)); code != 409 || out["peer_vip"] != true {
		t.Errorf("an apply without peer_vip: %d %v", code, out)
	}
	code, out := call(t, h, "POST", "/v1/apply", applyBody(true))
	if code != 200 || b.Mgr.Status() == nil {
		t.Fatalf("apply: %d %v; the peer pending: %v", code, out, b.Mgr.Status())
	}
	id := out["pending"].(map[string]any)["id"].(string)
	if code, out := call(t, h, "POST", "/v1/confirm", `{"id":"`+id+`"}`); code != 200 {
		t.Fatalf("confirm: %d %v", code, out)
	}
	if !strings.Contains(vipOf(t, a), "10.20.0.5/24") || !strings.Contains(vipOf(t, b), "10.20.0.5/24") || b.Mgr.Status() != nil {
		t.Errorf("after the confirm: A %s, B %s (B was %s), B pending %v", vipOf(t, a), vipOf(t, b), before, b.Mgr.Status())
	}

	// a second change, rolled back: both nodes keep .5
	doc, _ = review(strings.Replace(newVIP, "10.20.0.5/24", "10.20.0.6/24", 1))
	if code, out := call(t, h, "POST", "/v1/apply", applyBody(true)); code != 200 {
		t.Fatalf("second apply: %d %v", code, out)
	}
	if code, out := call(t, h, "POST", "/v1/rollback", ""); code != 200 {
		t.Fatalf("rollback: %d %v", code, out)
	}
	if b.Mgr.Status() != nil || !strings.Contains(vipOf(t, b), "10.20.0.5/24") {
		t.Errorf("after the rollback the peer has %s, pending %v", vipOf(t, b), b.Mgr.Status())
	}
	if needScope("POST", PeerVIPApplyPath) != PeerScope || needScope("POST", PeerVIPPlanPath) != PeerScope {
		t.Error("the peer VIP routes are not peer scope")
	}
}
