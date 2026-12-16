// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func homeDoc(t *testing.T) string {
	t.Helper()
	node, _ := os.ReadFile("../../examples/home/node.yml")
	shared, _ := os.ReadFile("../../examples/home/dmzd.yml")
	doc, err := config.Merge(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	return string(doc)
}

func wgPub(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func resolveDoc(t *testing.T, doc string) *model.Model {
	t.Helper()
	v, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(v)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R-API-32, Q-WEB-17: a WireGuard site from the page is what `vpn site add` makes (its own tunnel in s2s, a /30 of the site pool, the next port) with the
// policy of a new site: our LANs may reach it, it may not reach them. The other peers stay; a bad key, no network or a name in use is refused with the reason.
func TestVPNSite_RAPI32_WireGuardSite(t *testing.T) {
	s, cfg := newService(t)
	doc := homeDoc(t)
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	h := Handler(s)
	post := func(r VPNSiteRequest) (int, map[string]any) {
		r.Base = homeBase([]byte(doc))
		b, _ := json.Marshal(r)
		return call(t, h, "POST", VPNSitePath, string(b))
	}
	pub := wgPub(t)
	code, out := post(VPNSiteRequest{Kind: "wireguard", Name: "branch", PublicKey: pub, Endpoint: "branch.example.net:51820", Networks: []string{"10.20.0.0/24"}})
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	newDoc, _ := out["document"].(string)
	m := resolveDoc(t, newDoc)
	tun, p := siteOf(m, "branch")
	if p == nil {
		t.Fatalf("no site branch in\n%s", newDoc)
	}
	pol := tun.EffectivePolicy(p)
	tests := []struct {
		name string
		ok   bool
	}{
		{"its own tunnel in namespace s2s", tun.Name == "branch" && tun.Group == "s2s"},
		{"a /30 of the site pool", tun.Addr.Net.Bits() == 30 && strings.HasPrefix(tun.Addr.Net.String(), "172.31.")},
		{"the peer's key, endpoint and networks", p.PublicKey == pub && p.Endpoint != nil && *p.Endpoint == "branch.example.net:51820" && len(p.Prefixes) == 1 && p.Prefixes[0].String() == "10.20.0.0/24"},
		{"the site may not reach our LANs", pol.Default == "deny"},
		{"our LANs may reach the site", pol.InboundDefault == "allow"},
		{"the address in the answer", out["address"] == p.IP.String()},
		{"the phones stay", strings.Contains(newDoc, "alex-phone")},
		{"a plan", out["plan"] != nil},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s\n%s", tc.name, newDoc)
		}
	}

	refused := []struct {
		name string
		req  VPNSiteRequest
		want string
	}{
		{"a bad key", VPNSiteRequest{Kind: "wireguard", Name: "b2", PublicKey: "nope", Networks: []string{"10.21.0.0/24"}}, "public key"},
		{"no network", VPNSiteRequest{Kind: "wireguard", Name: "b2", PublicKey: pub}, "networks"},
		{"a name in use", VPNSiteRequest{Kind: "wireguard", Name: "alex-phone", PublicKey: wgPub(t), Networks: []string{"10.21.0.0/24"}}, "already exists"},
		{"an unknown kind", VPNSiteRequest{Kind: "gre", Name: "b2", Networks: []string{"10.21.0.0/24"}}, "kind"},
		{"a bad direction", VPNSiteRequest{Kind: "wireguard", Name: "b2", PublicKey: wgPub(t), Networks: []string{"10.21.0.0/24"}, ToSite: "maybe"}, "allow or deny"},
	}
	for _, tc := range refused {
		code, out := post(tc.req)
		if e, _ := out["error"].(string); code != 400 || !strings.Contains(e, tc.want) {
			t.Errorf("%s: %d %v", tc.name, code, out)
		}
	}
	if needScope("POST", VPNSitePath) != "plan" || needScope("GET", VPNSitePath+"/branch") != "read" {
		t.Error("POST /v1/vpn/site is not scope plan, or GET not read")
	}
}

// R-API-32, Q-WEB-17: an IPsec site from the page: a tunnel of ipsec.tunnels with our LAN networks by default, the new-site policy, and its key in
// /etc/dmz/ipsec/NAME.psk (mode 0600) written before the plan. A key is refused over plain HTTP, below the admin scope, or when short, and then nothing is written.
func TestVPNSite_RAPI32_IPsecSiteStoresTheKeyFirst(t *testing.T) {
	s, cfg := newService(t)
	s.Root = t.TempDir()
	doc := homeDoc(t)
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(s.Root, "etc/dmz/ipsec/hq.psk")
	req := VPNSiteRequest{Base: homeBase([]byte(doc)), Kind: "ipsec", Name: "hq", Peer: "198.51.100.7", Networks: []string{"10.20.0.0/24"}, PSK: "correct horse battery staple"}

	// over the plain-HTTP handler the key is refused
	b, _ := json.Marshal(req)
	if code, out := call(t, Handler(s), "POST", VPNSitePath, string(b)); code != 403 {
		t.Errorf("a key over plain HTTP: %d %v", code, out)
	}
	if _, err := os.Stat(keyFile); err == nil {
		t.Fatal("the refused key was written")
	}
	short := req
	short.PSK = "short"
	if _, err := s.VPNSite(context.Background(), short, func() error { return nil }); err == nil || !strings.Contains(err.Error(), "at least 16") {
		t.Errorf("a short key: %v", err)
	}

	v, err := s.VPNSite(context.Background(), req, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	m := resolveDoc(t, v.Document)
	tun := m.IPsecTunnel("hq")
	if tun == nil {
		t.Fatalf("no IPsec tunnel hq in\n%s", v.Document)
	}
	sp := tun.IPsec
	key, _ := os.ReadFile(keyFile)
	fi, _ := os.Stat(keyFile)
	var locals []string
	for _, n := range sp.LocalNets {
		locals = append(locals, n.String())
	}
	tests := []struct {
		name string
		ok   bool
	}{
		{"the peer and its networks", sp.Peer == "198.51.100.7" && len(sp.PeerNets) == 1 && sp.PeerNets[0].String() == "10.20.0.0/24"},
		{"our networks are the LANs", strings.Join(locals, ",") == "192.168.10.0/24,192.168.20.0/24,192.168.30.0/24"},
		{"the key file is named", sp.PSKFile == "/etc/dmz/ipsec/hq.psk" && v.KeyFile == sp.PSKFile && v.KeyStored},
		{"the key is written, mode 0600", strings.TrimSpace(string(key)) == "correct horse battery staple" && fi != nil && fi.Mode().Perm() == 0o600},
		{"the document never has the key", !strings.Contains(v.Document, "horse")},
		{"this side starts it", sp.Initiate},
		{"the site may not reach our LANs", tun.Policy.Default == "deny"},
		{"our LANs may reach the site", tun.Policy.InboundDefault == "allow"},
		{"a plan", v.Plan != nil},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s\n%s", tc.name, v.Document)
		}
	}
	denied := func() error { return &VPNSiteForbidden{"no"} }
	req.Name = "hq2"
	if _, err := s.VPNSite(context.Background(), req, denied); err == nil {
		t.Error("a key below the admin scope was taken")
	}
	if _, err := os.Stat(filepath.Join(s.Root, "etc/dmz/ipsec/hq2.psk")); err == nil {
		t.Error("the refused key was written")
	}
}

// R-API-33: the other end's settings from the saved configuration: a WireGuard site's names this tunnel's public key and the site's own address; an IPsec
// tunnel's mirror the networks and name the proposals, never the key; an unknown name is 404.
func TestVPNSite_RAPI33_TheOtherEnd(t *testing.T) {
	s, cfg := newService(t)
	s.Root = t.TempDir()
	doc := homeDoc(t)
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	v, err := s.VPNSite(context.Background(), VPNSiteRequest{Base: homeBase([]byte(doc)), Kind: "wireguard", Name: "branch", PublicKey: wgPub(t), Endpoint: "branch.example.net:51820", Networks: []string{"10.20.0.0/24"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(v.Document), 0o640); err != nil {
		t.Fatal(err)
	}
	v2, err := s.VPNSite(context.Background(), VPNSiteRequest{Base: homeBase([]byte(v.Document)), Kind: "ipsec", Name: "hq", Peer: "198.51.100.7", Networks: []string{"10.30.0.0/24"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(v2.Document), 0o640); err != nil {
		t.Fatal(err)
	}
	ours := wgPub(t)
	s.ReadBoxFile = func(p string) ([]byte, error) {
		if p == "/etc/dmz/wg/branch/public.key" {
			return []byte(ours + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
	h := Handler(s)
	_, wg := call(t, h, "GET", VPNSitePath+"/branch", "")
	_, ip := call(t, h, "GET", VPNSitePath+"/hq", "")
	code, _ := call(t, h, "GET", VPNSitePath+"/nowhere", "")
	wgText, _ := wg["remote"].(string)
	ipText, _ := ip["remote"].(string)
	tests := []struct {
		name string
		ok   bool
	}{
		{"wireguard: our key", wg["kind"] == "wireguard" && strings.Contains(wgText, "PublicKey = "+ours)},
		{"wireguard: the site's address and our LANs", strings.Contains(wgText, "Address = "+v.Address+"/30") && strings.Contains(wgText, "192.168.10.0/24")},
		{"ipsec: networks mirrored", ip["kind"] == "ipsec" && strings.Contains(ipText, "local networks:   10.30.0.0/24") && strings.Contains(ipText, "remote networks:  192.168.10.0/24")},
		{"ipsec: the proposals", strings.Contains(ipText, "aes256gcm16-prfsha384-ecp384")},
		{"ipsec: no key path or value", !strings.Contains(ipText, ".psk")},
		{"unknown: 404", code == 404},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s\n%s\n%s", tc.name, wgText, ipText)
		}
	}
}
