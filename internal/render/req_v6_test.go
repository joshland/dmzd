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

// inOrder reports the first of want that is missing from s or out of order.
func inOrder(s string, want ...string) string {
	pos := 0
	for _, w := range want {
		i := strings.Index(s[pos:], w)
		if i < 0 {
			return w
		}
		pos += i + len(w)
	}
	return ""
}

func goldenErrors(t *testing.T, names ...string) {
	t.Helper()
	dir := filepath.Join("..", "..", "reference", "golden_errors")
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			doc, err := config.Load(filepath.Join(dir, name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(dir, name+".errors"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(validate.Validate(doc), "\n") + "\n"; got != string(want) {
				t.Errorf("errors differ:\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

// R-V6-2. IPv6 is on when wan.ipv6 or a LAN ipv6 is set; off disables it in sysctl and networkd, on enables forwarding and the rest of the block.
func TestV6_RV62_OnAndOff(t *testing.T) {
	off, _ := fileText(renderExample(t, "gateway-standalone"), "/etc/sysctl.d/90-dmz.conf")
	for _, s := range []string{"net.ipv6.conf.all.disable_ipv6 = 1", "net.ipv6.conf.default.disable_ipv6 = 1"} {
		if !strings.Contains(off, s) {
			t.Errorf("off: missing %q", s)
		}
	}
	if strings.Contains(off, "forwarding") && strings.Contains(off, "net.ipv6.conf.all.forwarding") {
		t.Error("off: IPv6 forwarding")
	}
	lan, _ := fileText(renderExample(t, "gateway-standalone"), "/etc/systemd/network/10-dmz-lan.network")
	if !strings.Contains(lan, "LinkLocalAddressing=no") || strings.Contains(lan, "Address=2") {
		t.Errorf("off: lan network:\n%s", lan)
	}
	if nft, _ := fileText(renderExample(t, "gateway-standalone"), "/etc/dmz/nftables.nft"); strings.Contains(nft, "icmpv6") || strings.Contains(nft, "ip6 ") {
		t.Error("off: v6 firewall rules")
	}
	for _, ex := range []string{"gateway-ipv6", "gateway-ipv6-slaac", "gateway-6in4", "gateway-ha-6in4"} {
		t.Run("on "+ex, func(t *testing.T) {
			on, _ := fileText(renderExample(t, ex), "/etc/sysctl.d/90-dmz.conf")
			for _, s := range []string{"net.ipv6.conf.all.disable_ipv6 = 0", "net.ipv6.conf.default.disable_ipv6 = 0", "net.ipv6.conf.all.forwarding = 1", "net.ipv6.conf.default.accept_ra = 0",
				"net.ipv6.conf.all.accept_redirects = 0", "net.ipv6.conf.all.use_tempaddr = 0"} {
				if !strings.Contains(on, s) {
					t.Errorf("missing %q", s)
				}
			}
			if strings.Contains(on, "disable_ipv6 = 1") {
				t.Error("disable_ipv6 = 1 with IPv6 on")
			}
			if dd, ok := fileText(renderExample(t, ex), "/etc/dnsdist.conf"); ok && !strings.Contains(dd, `addLocal("[::]:53")`) {
				t.Error("dnsdist does not listen on [::]:53")
			}
		})
	}
	ha, _ := fileText(renderExample(t, "gateway-ha-6in4"), "/etc/conntrackd/conntrackd.conf")
	if !strings.Contains(ha, "IPv6-ICMP") {
		t.Error("with HA conntrackd syncs IPv6-ICMP when IPv6 is on")
	}
}

// R-V6-3. A static WAN: the v6 address and gateway after the IPv4 lines, LinkLocalAddressing=ipv6, IPv6AcceptRA=no.
func TestV6_RV63_StaticWAN(t *testing.T) {
	wan, _ := fileText(renderExample(t, "gateway-ipv6"), "/etc/systemd/network/10-dmz-wan.network")
	if m := inOrder(wan, "Address=203.0.113.2/29", "Gateway=203.0.113.1", "Address=2001:db8:ffff::2/64", "Gateway=2001:db8:ffff::1", "LinkLocalAddressing=ipv6", "IPv6AcceptRA=no"); m != "" {
		t.Errorf("%q missing or out of order:\n%s", m, wan)
	}
}

// R-V6-4. A SLAAC WAN: no v6 address; LinkLocalAddressing=ipv6, IPv6AcceptRA=yes, [IPv6AcceptRA] UseDNS=no before [Link]. A tunnel WAN gets no v6 itself.
func TestV6_RV64_SlaacWAN(t *testing.T) {
	wan, _ := fileText(renderExample(t, "gateway-ipv6-slaac"), "/etc/systemd/network/10-dmz-wan.network")
	if m := inOrder(wan, "LinkLocalAddressing=ipv6", "IPv6AcceptRA=yes", "[IPv6AcceptRA]\nUseDNS=no", "[Link]"); m != "" {
		t.Errorf("%q missing or out of order:\n%s", m, wan)
	}
	for _, l := range strings.Split(wan, "\n") {
		if strings.HasPrefix(l, "Address=") && strings.Contains(l, ":") {
			t.Errorf("v6 address line %q with slaac", l)
		}
	}
	if want := goldenText(t, "gateway-ipv6-slaac", "etc__systemd__network__10-dmz-wan.network"); wan != want {
		t.Error("differs from the golden")
	}
	// mode tunnel: the WAN device itself carries no v6
	tw, _ := fileText(renderExample(t, "gateway-6in4"), "/etc/systemd/network/10-dmz-wan.network")
	if !strings.Contains(tw, "LinkLocalAddressing=no") || !strings.Contains(tw, "IPv6AcceptRA=no") {
		t.Errorf("tunnel WAN:\n%s", tw)
	}
	// slaac refuses address, gateway and tunnel
	for _, extra := range []string{"address: 2001:db8:ffff::2/64", "gateway: 2001:db8:ffff::1"} {
		text := strings.Replace(exampleText(t, "gateway-ipv6-slaac"), "ipv6: {mode: slaac}", "ipv6: {mode: slaac, "+extra+"}", 1)
		doc, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if errs := validate.Validate(doc); len(errs) == 0 {
			t.Errorf("slaac with %q accepted", extra)
		}
	}
}

// R-V6-5. Per LAN zone with ipv6: the address after the IPv4 ones, LinkLocalAddressing=ipv6, IPv6AcceptRA=no; RDNSS; refusals (prefix /64, overlap).
func TestV6_RV65_LanZones(t *testing.T) {
	lan, _ := fileText(renderExample(t, "gateway-ipv6"), "/etc/systemd/network/10-dmz-lan.network")
	if m := inOrder(lan, "Address=10.20.0.1/24", "Address=2001:db8:20::1/64", "LinkLocalAddressing=ipv6", "IPv6AcceptRA=no"); m != "" {
		t.Errorf("%q missing or out of order:\n%s", m, lan)
	}
	if !strings.Contains(lan, "EmitDNS=yes\nDNS=2001:db8:20::1") {
		t.Error("ipv6.dns auto with dns.enabled is this node's address")
	}
	// several zones: a ULA /64 each, dns: false gives no RDNSS
	text := exampleText(t, "gateway-multi-lan")
	text = strings.Replace(text, "    address: 10.20.0.1/24\n", "    address: 10.20.0.1/24\n    ipv6: {prefix: \"fd00:20::/64\"}\n", 1)
	text = strings.Replace(text, "    address: 10.30.0.1/24\n", "    address: 10.30.0.1/24\n    ipv6: {prefix: \"fd00:30::/64\", dns: false}\n", 1)
	if !strings.Contains(text, "fd00:30") || !strings.Contains(text, "fd00:20") {
		t.Skip("multi-lan example has another layout")
	}
	p := renderText(t, text)
	var emit []string
	for _, f := range p.Files {
		if strings.Contains(f.Path, "10-dmz-lan") && strings.HasSuffix(f.Path, ".network") {
			emit = append(emit, f.Path)
		}
	}
	if len(emit) < 2 {
		t.Fatalf("lan networks: %v", emit)
	}
	any20, any30 := false, false
	for _, path := range emit {
		c, _ := fileText(p, path)
		if strings.Contains(c, "Address=fd00:20::1/64") {
			any20 = true
		}
		if strings.Contains(c, "Prefix=fd00:30::/64") && strings.Contains(c, "EmitDNS=no") {
			any30 = true
		}
	}
	if !any20 || !any30 {
		t.Errorf("zone addresses/RDNSS: fd00:20 %v fd00:30 %v", any20, any30)
	}
	goldenErrors(t, "lan-ipv6-a", "lan-ipv6-b", "lan-ipv6-c", "lan-ipv6-d", "cross-ipv6-overlap")
}

// R-V6-6. RA without HA: IPv6SendRA=yes after IPv6AcceptRA=no, then [IPv6SendRA] and [IPv6Prefix] sections; golden layout.
func TestV6_RV66_SendRA(t *testing.T) {
	for _, ex := range []string{"gateway-ipv6", "gateway-6in4"} {
		t.Run(ex, func(t *testing.T) {
			lan, _ := fileText(renderExample(t, ex), "/etc/systemd/network/10-dmz-lan.network")
			if want := goldenText(t, ex, "etc__systemd__network__10-dmz-lan.network"); lan != want {
				t.Fatalf("differs from the golden:\n%s", lan)
			}
			if m := inOrder(lan, "IPv6AcceptRA=no\nIPv6SendRA=yes", "[IPv6SendRA]\nManaged=no\nOtherInformation=no\nRouterLifetimeSec=1800\nEmitDNS=", "[IPv6Prefix]\nPrefix=",
				"OnLink=yes\nAddressAutonomousConfiguration=yes", "[Link]"); m != "" {
				t.Errorf("%q missing or out of order:\n%s", m, lan)
			}
		})
	}
	// ra: false stops the advertisements (the lab zone of gateway-ipv6-slaac)
	p := renderExample(t, "gateway-ipv6-slaac")
	office, _ := fileText(p, "/etc/systemd/network/10-dmz-lan.network")
	lab, _ := fileText(p, "/etc/systemd/network/10-dmz-lan-lab.network")
	if office == "" || lab == "" {
		t.Fatal("zone network files not found")
	}
	if !strings.Contains(office, "IPv6SendRA=yes") || strings.Contains(lab, "IPv6SendRA") || strings.Contains(lab, "[IPv6Prefix]") {
		t.Errorf("ra default/false:\n%s\n---\n%s", office, lab)
	}
}

// R-V6-8. DNS over v6: dnsdist listens on [::]:53, the zone's v6 prefix is in its client networks, lease names have A records only.
func TestV6_RV68_DNS(t *testing.T) {
	p := renderExample(t, "gateway-ipv6")
	if c, _ := fileText(p, "/etc/dnsdist.conf"); !strings.Contains(c, `addLocal("[::]:53")`) {
		t.Error("no [::]:53 listener")
	}
	if d, _ := fileText(p, "/etc/dmz/dns-overrides.lua"); !strings.Contains(d, `"2001:db8:20::/64"`) {
		t.Errorf("the zone's v6 prefix is not a DNS client network:\n%s", d)
	}
	if c, _ := fileText(renderExample(t, "gateway-standalone"), "/etc/dnsdist.conf"); strings.Contains(c, "[::]") {
		t.Error("v4-only box listens on v6")
	}
}

// R-V6-9. IPv6 with HA: only a tunnel WAN, the LAN needs its own address and ha.vip.lan6; networkd never sends RAs; the tunnel is ActivationPolicy=manual.
func TestV6_RV69_HA(t *testing.T) {
	p := renderExample(t, "gateway-ha-6in4")
	lan, _ := fileText(p, "/etc/systemd/network/10-dmz-lan.network")
	if !strings.Contains(lan, "Address=2001:470:1f0f:abc::2/64") || strings.Contains(lan, "IPv6SendRA") || strings.Contains(lan, "[IPv6Prefix]") || strings.Contains(lan, "abc::1") {
		t.Errorf("lan network under HA:\n%s", lan)
	}
	tun, _ := fileText(p, "/etc/systemd/network/10-dmz-tunnel-he-wan0.network")
	if !strings.Contains(tun, "ActivationPolicy=manual") {
		t.Errorf("tunnel network:\n%s", tun)
	}
	if nd, _ := fileText(p, "/etc/systemd/network/05-dmz-tunnel-he-wan0.netdev"); !strings.Contains(nd, "Local=203.0.113.3") {
		t.Errorf("the tunnel's local address is the WAN VIP:\n%s", nd)
	}
	if sc, _ := fileText(p, "/etc/sysctl.d/90-dmz.conf"); !strings.Contains(sc, "net.ipv6.ip_nonlocal_bind = 0") {
		t.Error("ip_nonlocal_bind must be 0 under HA")
	}
	if ka, _ := fileText(p, "/etc/keepalived/keepalived.conf"); strings.Contains(ka, "abc::1") {
		t.Error("keepalived carries no v6 VIPs")
	}
	if nh, _ := fileText(renderExample(t, "gateway-6in4"), "/etc/systemd/network/10-dmz-tunnel-he-wan0.network"); strings.Contains(nh, "ActivationPolicy") {
		t.Error("ActivationPolicy without HA")
	}
	goldenErrors(t, "cross-ha-ipv6", "cross-ha-ipv6-tunnel", "cross-ha-ipv6-tunnel2", "cross-ha-ipv6-parse")
}

// R-V6-10. conntrackd under HA ignores every own v6 address (sorted, one line each) and syncs IPv6-ICMP when IPv6 is on.
func TestV6_RV610_Conntrackd(t *testing.T) {
	ct, _ := fileText(renderExample(t, "gateway-ha-6in4"), "/etc/conntrackd/conntrackd.conf")
	if m := inOrder(ct, "IPv6_address 2001:470:1f0e:abc::2\n", "IPv6_address 2001:470:1f0f:abc::1\n", "IPv6_address 2001:470:1f0f:abc::2\n"); m != "" {
		t.Errorf("%q missing or unsorted", m)
	}
	if !strings.Contains(ct, "IPv6-ICMP") || !strings.Contains(ct, "IPv4_address 203.0.113.3") {
		t.Error("IPv6-ICMP or the v4 ignores are missing")
	}
	v4, _ := fileText(renderExample(t, "gateway-ha-vpn"), "/etc/conntrackd/conntrackd.conf")
	if strings.Contains(v4, "IPv6") {
		t.Error("a v4-only pair has v6 lines in conntrackd.conf")
	}
}

// R-V6-11. radvd under HA: package, config (golden), service not enabled and state left alone; without HA it is removed.
func TestV6_RV611_Radvd(t *testing.T) {
	p := renderExample(t, "gateway-ha-6in4")
	conf, ok := fileText(p, "/etc/radvd.conf")
	if !ok {
		t.Fatal("no radvd.conf")
	}
	if want := goldenText(t, "gateway-ha-6in4", "etc__radvd.conf"); conf != want {
		t.Errorf("differs from the golden:\n%s", conf)
	}
	for _, s := range []string{"interface lan0 {", "MaxRtrAdvInterval 100;", "prefix 2001:470:1f0f:abc::/64 {", "RDNSS 2001:470:1f0f:abc::1 {"} {
		if !strings.Contains(conf, s) {
			t.Errorf("missing %q", s)
		}
	}
	pkg := false
	for _, k := range p.Packages {
		pkg = pkg || k == "radvd"
	}
	if !pkg {
		t.Error("package radvd")
	}
	for _, s := range p.Services {
		if s.Name == "radvd.service" && (s.Enabled || s.State != nil) {
			t.Errorf("radvd.service enabled/state: %+v", s)
		}
	}
	for _, f := range p.Files {
		if f.Path == "/etc/radvd.conf" && (f.Mode != 0o644 || f.Component != "ha" || len(f.Notify) != 0) {
			t.Errorf("radvd.conf mode/component/notify: %o %s %v", f.Mode, f.Component, f.Notify)
		}
	}
	if _, ok := fileText(renderExample(t, "gateway-ipv6"), "/etc/radvd.conf"); ok {
		t.Error("radvd.conf rendered without HA")
	}
	if !containsStr(renderExample(t, "gateway-ipv6").OwnedGlobs, "/etc/radvd.conf") {
		t.Error("radvd.conf is still owned without HA")
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
