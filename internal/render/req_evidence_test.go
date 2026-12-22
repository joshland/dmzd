// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestSEC_RSEC8_HAPeerReachesOnlyWhatHANeeds: R-SEC-8, R-FW-19. With HA, the input rules that name the HA interface accept exactly
// VRRP, conntrackd (udp 3780), ssh and the Kea HA API (tcp 22, 8000), the guard sync port of a pair with a sync key (Q-HA-18, report-56) and
// ping, each matched on the HA interface and the peer address; keepalived ignores a VRRP advert from any other address.
func TestSEC_RSEC8_HAPeerReachesOnlyWhatHANeeds(t *testing.T) {
	p := rqPlan(t, "gateway-ha-vpn", "")
	want := []string{
		`iifname "ha0" ip saddr 192.168.255.2 ip protocol vrrp accept`,
		`iifname "ha0" ip saddr 192.168.255.2 udp dport 3780 accept`,
		`iifname "ha0" ip saddr 192.168.255.2 tcp dport { 22, 8000 } accept`,
		`iifname "ha0" ip saddr 192.168.255.2 tcp dport 7307 accept`,
		`iifname "ha0" ip saddr 192.168.255.2 meta l4proto icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept`,
	}
	for _, path := range []string{"/etc/dmz/nftables.nft"} {
		var got []string
		for _, l := range strings.Split(rqFile(t, p, path), "\n") {
			if i := strings.Index(l, " comment "); i >= 0 {
				l = l[:i]
			}
			if l = strings.TrimSpace(l); strings.HasPrefix(l, `iifname "ha0" ip saddr `) && strings.HasSuffix(l, "accept") { // the link-local rules (Q-HA-22) are ip6 saddr and tested apart
				got = append(got, l)
			}
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: HA interface rules\n got: %q\nwant: %q", path, got, want)
		}
	}
	if k := rqFile(t, p, "/etc/keepalived/keepalived.conf"); !strings.Contains(k, "vrrp_check_unicast_src") {
		t.Error("keepalived lacks vrrp_check_unicast_src")
	}
}

// TestOverlay_ROVL6_HASignalsStayNative: R-OVL-6. With the admin overlay on, nothing that carries an HA signal (keepalived, conntrackd, the
// HA scripts) names an overlay interface; the heartbeat, VRRP and conntrackd stay on the HA interface.
func TestOverlay_ROVL6_HASignalsStayNative(t *testing.T) {
	p := Render(adminModel(t, "primary", ""))
	if p.File("/etc/systemd/network/06-dmz-wgadm-lan.netdev") == nil {
		t.Fatal("the overlay is not rendered")
	}
	n := 0
	for _, f := range p.Files {
		if !(strings.HasPrefix(f.Path, "/etc/keepalived/") || strings.HasPrefix(f.Path, "/etc/conntrackd/") || strings.HasPrefix(f.Path, "/usr/lib/dmz/ha/")) {
			continue
		}
		n++
		if strings.Contains(f.Content, "wgadm") {
			t.Errorf("%s names an overlay interface", f.Path)
		}
	}
	if n == 0 {
		t.Fatal("no HA signal file found")
	}
	if k := rqFile(t, p, "/etc/keepalived/keepalived.conf"); !strings.Contains(k, "interface ha0") {
		t.Error("VRRP is not on the HA interface")
	}
}

// TestBird_RBGP9_HAWithABirdWAN: R-BGP-9, R-BGP-8. HA with a bird WAN: no WAN virtual address and no WAN gateway track script;
// keepalived tracks the LAN and WAN interfaces and the maintenance file only; ha.vip.wan is refused; the bird gate is rendered.
func TestBird_RBGP9_HAWithABirdWAN(t *testing.T) {
	p := rqPlan(t, "gateway-bird-ha", "")
	k := rqFile(t, p, "/etc/keepalived/keepalived.conf")
	if strings.Contains(k, "track_script") || strings.Contains(k, "vrrp_script") {
		t.Error("a bird WAN has no gateway ping track script")
	}
	rqOrder(t, "keepalived", k, "virtual_ipaddress {\n        10.10.0.1/24 dev lan0\n    }", "track_interface {\n        lan0\n        wan0\n    }", "track_file {\n        dmz_maint\n        dmz_held\n        dmz_hold\n    }") // the guard runs in a VIP pair that names the key (R-HA-33)
	if strings.Contains(k, "dev wan0") {
		t.Error("a bird WAN carries no WAN VIP")
	}
	if g := p.File("/usr/lib/dmz/ha/bird-gate.sh"); g == nil {
		t.Error("no bird gate (R-BGP-8)")
	}
	// ha.vip.wan is refused
	text := strings.Replace(readExample(t, "gateway-bird-ha"), "  vip:\n", "  vip:\n    wan: 203.0.113.9/24\n", 1)
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	errs := validate.Validate(doc)
	found := false
	for _, e := range errs {
		found = found || strings.HasPrefix(e, "ha.vip.wan")
	}
	if !found {
		t.Errorf("ha.vip.wan is not refused: %q", errs)
	}
}

func readExample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
