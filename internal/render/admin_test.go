// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

const adminKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE="

func adminModel(t *testing.T, role, extra string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), "role: primary", "role: "+role, 1) + "\nschema_version: 2\nadmin:\n  enabled: true\n  prefix: fd5a:1c2d:3e4f::/64\n" + extra
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAdminOverlay_Render(t *testing.T) {
	extra := "  paths: [lan, ha]\n  peer:\n    public_key: " + adminKey + "\n    endpoints: {lan: 10.10.0.2, ha: 192.168.255.2}\n"
	for _, tc := range []struct {
		role, lanSelf, haSelf string
	}{
		{"primary", "fd5a:1c2d:3e4f::1/112", "fd5a:1c2d:3e4f::1:1/112"},
		{"secondary", "fd5a:1c2d:3e4f::2/112", "fd5a:1c2d:3e4f::1:2/112"},
	} {
		p := Render(adminModel(t, tc.role, extra))
		nd := p.File("/etc/systemd/network/06-dmz-wgadm-lan.netdev")
		if nd == nil {
			t.Fatalf("%s: no lan netdev", tc.role)
		}
		for _, want := range []string{"Name=wgadm-lan", "ListenPort=51900", "PrivateKeyFile=/etc/dmz/admin/overlay.key", "PublicKey=" + adminKey,
			"Endpoint=10.10.0.2:51900", "PersistentKeepalive=25"} {
			if !strings.Contains(nd.Content, want) {
				t.Errorf("%s lan netdev lacks %q:\n%s", tc.role, want, nd.Content)
			}
		}
		if ha := p.File("/etc/systemd/network/06-dmz-wgadm-ha.netdev"); ha == nil || !strings.Contains(ha.Content, "ListenPort=51901") || !strings.Contains(ha.Content, "Endpoint=192.168.255.2:51901") {
			t.Errorf("%s: ha netdev wrong: %v", tc.role, ha)
		}
		if n := p.File("/etc/systemd/network/26-dmz-wgadm-lan.network"); n == nil || !strings.Contains(n.Content, "Address="+tc.lanSelf) {
			t.Errorf("%s: lan network wrong (want %s): %v", tc.role, tc.lanSelf, n)
		}
		if n := p.File("/etc/systemd/network/26-dmz-wgadm-ha.network"); n == nil || !strings.Contains(n.Content, "Address="+tc.haSelf) {
			t.Errorf("%s: ha network wrong (want %s): %v", tc.role, tc.haSelf, n)
		}
	}
}

// TestAdminOverlay_ROVL2_EveryPathUsesTheNodeKey is report-79 (Q-OVL-1): both paths read the node's one overlay key and carry the peer's one public key,
// so the ha path's handshake works with the key the peer sent once.
func TestAdminOverlay_ROVL2_EveryPathUsesTheNodeKey(t *testing.T) {
	extra := "  paths: [lan, ha]\n  peer:\n    public_key: " + adminKey + "\n    endpoints: {lan: 10.10.0.2, ha: 192.168.255.2}\n"
	p := Render(adminModel(t, "primary", extra))
	for _, path := range []string{"lan", "ha"} {
		nd := p.File("/etc/systemd/network/06-dmz-wgadm-" + path + ".netdev")
		if nd == nil {
			t.Fatalf("no %s netdev", path)
		}
		if strings.Count(nd.Content, "PrivateKeyFile=") != 1 || !strings.Contains(nd.Content, "PrivateKeyFile="+model.AdminKeyFile+"\n") {
			t.Errorf("the %s path does not read the node key %s:\n%s", path, model.AdminKeyFile, nd.Content)
		}
		if !strings.Contains(nd.Content, "PublicKey="+adminKey+"\n") {
			t.Errorf("the %s path lacks the peer's key:\n%s", path, nd.Content)
		}
	}
}

func TestAdminOverlay_NeverFiltered(t *testing.T) {
	p := Render(adminModel(t, "primary", ""))
	for _, path := range []string{"/etc/dmz/nftables.hold", "/etc/dmz/nftables.nft"} {
		f := p.File(path)
		if f == nil || !strings.Contains(f.Content, "udp dport 51900 accept") {
			t.Errorf("%s does not accept the overlay port", path)
		}
	}
}

// TestAdminOverlay_ROVL8_PeerEchoAccepted is report-82: the doctor's path check of the overlay (R-DOC-2) pings the peer's overlay address, so each
// path's interface accepts ICMPv6 echo-request from the peer's address of that path, in both rulesets, and from no other source or interface.
func TestAdminOverlay_ROVL8_PeerEchoAccepted(t *testing.T) {
	extra := "  paths: [lan, ha]\n  peer:\n    public_key: " + adminKey + "\n    endpoints: {lan: 10.10.0.2, ha: 192.168.255.2}\n"
	for _, tc := range []struct{ role, lanPeer, haPeer string }{
		{"primary", "fd5a:1c2d:3e4f::2", "fd5a:1c2d:3e4f::1:2"},
		{"secondary", "fd5a:1c2d:3e4f::1", "fd5a:1c2d:3e4f::1:1"},
	} {
		p := Render(adminModel(t, tc.role, extra))
		for _, path := range []string{"/etc/dmz/nftables.hold", "/etc/dmz/nftables.nft"} {
			f := p.File(path)
			if f == nil {
				t.Fatalf("no %s", path)
			}
			for _, want := range []string{
				`iifname "wgadm-lan" ip6 saddr ` + tc.lanPeer + ` meta l4proto ipv6-icmp icmpv6 type echo-request accept`,
				`iifname "wgadm-ha" ip6 saddr ` + tc.haPeer + ` meta l4proto ipv6-icmp icmpv6 type echo-request accept`,
			} {
				if !strings.Contains(f.Content, want) {
					t.Errorf("%s %s lacks %q", tc.role, path, want)
				}
			}
			for _, l := range strings.Split(f.Content, "\n") {
				if strings.Contains(l, "wgadm-") && strings.Contains(l, "echo-request") && !strings.Contains(l, "ip6 saddr "+tc.lanPeer+" ") && !strings.Contains(l, "ip6 saddr "+tc.haPeer+" ") {
					t.Errorf("%s %s: an overlay echo rule without the peer's address: %s", tc.role, path, l)
				}
			}
		}
	}
}

func TestAdminOverlay_NoPeerStillRendersTheInterface(t *testing.T) {
	p := Render(adminModel(t, "primary", ""))
	nd := p.File("/etc/systemd/network/06-dmz-wgadm-lan.netdev")
	if nd == nil || strings.Contains(nd.Content, "WireGuardPeer") {
		t.Fatalf("want an interface without a peer: %v", nd)
	}
}

// R-OVL-6: the overlay carries the API, so the main ruleset accepts tcp 8443 arriving on each overlay interface (found by the A-3 rig block N11,
// which had to insert the rule by hand); the rule is bound to the overlay interface, never to the underlay or a LAN.
func TestAdminOverlay_ROVL6_APIPortIsAcceptedOnTheOverlay(t *testing.T) {
	m := adminModel(t, "primary", "")
	p := Render(m)
	f := p.File("/etc/dmz/nftables.nft")
	if f == nil || len(m.Admin.Paths) == 0 {
		t.Fatal("no main ruleset or no overlay path")
	}
	for _, ap := range m.Admin.Paths {
		want := `iifname "` + ap.Iface + `" tcp dport 8443 accept`
		ifc := ap.Iface
		if !strings.Contains(f.Content, want) {
			t.Errorf("the main ruleset does not accept the API on %s (want %q)", ifc, want)
		}
	}
	for _, l := range strings.Split(f.Content, "\n") {
		if strings.Contains(l, "tcp dport 8443 accept") && !strings.Contains(l, "wgadm-") {
			t.Errorf("an API accept that is not bound to an overlay interface: %s", l)
		}
	}
}
