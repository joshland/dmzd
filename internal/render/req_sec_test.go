// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

const nftPath = "/etc/dmz/nftables.nft"

// renderMut renders an example after a text edit of its YAML; every edit must change the text (so a stale anchor fails the test) and the result must validate.
func renderMut(t *testing.T, example string, edits ...[2]string) *plan.Plan {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", example+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, e := range edits {
		if !strings.Contains(text, e[0]) {
			t.Fatalf("%s: edit anchor %q not found", example, e[0])
		}
		text = strings.ReplaceAll(text, e[0], e[1])
	}
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) != 0 {
		t.Fatalf("mutated %s does not validate: %v", example, errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

func mustFile(t *testing.T, p *plan.Plan, path string) string {
	t.Helper()
	s, ok := fileText(p, path)
	if !ok {
		t.Fatalf("%s not rendered", path)
	}
	return s
}

func checkLines(t *testing.T, label, text string, want, absent []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s: missing %q", label, w)
		}
	}
	for _, a := range absent {
		if strings.Contains(text, a) {
			t.Errorf("%s: unexpected %q", label, a)
		}
	}
}

// R-SEC-7. TestSEC_RSEC7_CommentsClipped: no rule comment of a rendered ruleset passes 128 bytes, whatever the data.
func TestSEC_RSEC7_CommentsClipped(t *testing.T) {
	ports := "ports: [22, 443, 2000,2001,2002,2003,2004,2005,2006,2007,2008,2009,2010,2011,2012,2013,2014,2015,2016,2017,2018,2019,2020,2021,2022,2023,2024,2025,2026,2027,2028,2029,2030,2031,2032,2033,2034,2035,2036,2037,2038,2039,2040,2041,2042,2043,2044,2045,2046,2047,2048,2049,2050,2051,2052,2053,2054,2055,2056,2057,2058,2059]"
	clipped := renderMut(t, "gateway-ha-vpn", [2]string{"ports: [22, 443]", ports})
	if nft := mustFile(t, clipped, nftPath); !strings.Contains(nft, "...\"") {
		t.Errorf("no comment was clipped, the test data is too short:\n%s", nft)
	}
	for ex, p := range map[string]*plan.Plan{"long port list": clipped, "ha-vpn": renderExample(t, "gateway-ha-vpn"), "standalone": renderExample(t, "gateway-standalone")} {
		nft := mustFile(t, p, nftPath)
		for _, l := range strings.Split(nft, "\n") {
			if _, c, ok := strings.Cut(l, ` comment "`); ok && len(strings.TrimSuffix(c, `"`)) > 128 {
				t.Errorf("%s: comment over 128 bytes: %s", ex, l)
			}
		}
	}
}

// R-SEC-9. TestSEC_RSEC9_ZonesDefaultDeny: LAN zones reach each other only as firewall.zones allows; the default is deny; between_zones: allow restores the old one-word rule.
func TestSEC_RSEC9_ZonesDefaultDeny(t *testing.T) {
	tests := []struct {
		name         string
		edits        [][2]string
		want, absent []string
	}{
		{"example", nil,
			[]string{`iifname "v20" oifname "v30" accept`, `iifname "v30" oifname "v20" counter jump drop_log`},
			[]string{`oifname { "v20", "v30" } accept`}},
		{"between_zones allow", [][2]string{{"firewall:\n", "firewall:\n  between_zones: allow\n"}},
			[]string{`iifname { "v20", "v30" } oifname { "v20", "v30" } accept`}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkLines(t, tc.name, mustFile(t, renderMut(t, "gateway-multi-lan", tc.edits...), nftPath), tc.want, tc.absent)
		})
	}
}

// R-SEC-13. TestSEC_RSEC13_TunnelToTunnelNeedsInbound: a packet from one tunnel to another goes through the destination's inbound chain after the source's outbound permission.
func TestSEC_RSEC13_TunnelToTunnelNeedsInbound(t *testing.T) {
	tests := []struct {
		name         string
		edits        [][2]string
		want, absent []string
	}{
		{"default allow hands over to the destination", [][2]string{{"        client_isolation: true\n        policy:\n          default: deny\n", "        client_isolation: true\n        policy:\n          default: allow\n"}},
			[]string{"ip daddr @src_branch1 counter jump inb_branch1"}, []string{"ip daddr @src_branch1 counter accept"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkLines(t, tc.name, mustFile(t, renderMut(t, "gateway-ha-vpn", tc.edits...), nftPath), tc.want, tc.absent)
		})
	}
	golden := mustFile(t, renderExample(t, "gateway-ha-vpn"), nftPath)
	checkLines(t, "example", golden, []string{`iifname "lan0" oifname "vh-s2s" ip daddr @src_branch1 jump inb_branch1`, "chain inb_branch1 {"}, nil)
}

// R-SEC-14. TestSEC_RSEC14_IcmpMeteredAndNflogCapped: ICMP to the box is limited per source (10/s, burst 10, v4 and v6) and the nflog copy of drops is capped by monitor.nflog_rate (0 = unlimited).
func TestSEC_RSEC14_IcmpMeteredAndNflogCapped(t *testing.T) {
	v4 := `add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } counter drop`
	tests := []struct {
		name         string
		example      string
		edits        [][2]string
		want, absent []string
	}{
		{"standalone", "gateway-standalone", nil,
			[]string{"set icmp4_src {", v4, `limit rate 100/second log prefix "dmz-drop: " group 1`}, []string{"limit rate 20/second accept"}},
		{"v6 meter", "gateway-ipv6", nil, []string{"set icmp6_src {", "add @icmp6_src { ip6 saddr limit rate over 10/second burst 10 packets } counter drop"}, nil},
		{"nflog_rate 0", "gateway-standalone", [][2]string{{"\nwan:\n", "\nmonitor:\n  nflog_rate: 0\nwan:\n"}}, nil, []string{`limit rate 100/second log prefix "dmz-drop: " group 1`}},
		{"nflog_rate 7", "gateway-standalone", [][2]string{{"\nwan:\n", "\nmonitor:\n  nflog_rate: 7\nwan:\n"}}, []string{`limit rate 7/second log prefix "dmz-drop: " group 1`}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkLines(t, tc.name, mustFile(t, renderMut(t, tc.example, tc.edits...), nftPath), tc.want, tc.absent)
		})
	}
}

// R-SEC-15. TestSEC_RSEC15_WanSshMetered: new ssh connections from the WAN side are metered per source (10/minute, burst 5) before the accept; LAN ssh is not metered; without ssh in wan_to_local there is no meter.
func TestSEC_RSEC15_WanSshMetered(t *testing.T) {
	with := mustFile(t, renderMut(t, "gateway-standalone", [2]string{"wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]"}), nftPath)
	meter := `iifname "wan0" tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 10/minute burst 5 packets } counter drop`
	checkLines(t, "with ssh", with, []string{"set ssh4_src {", meter, `iifname "wan0" tcp dport 22 accept`}, []string{`iifname "lan0" tcp dport 22 ct state new`})
	if a, b := strings.Index(with, "add @ssh4_src"), strings.Index(with, `iifname "wan0" tcp dport 22 accept`); a < 0 || b < 0 || a > b {
		t.Errorf("the meter does not come before the accept (%d, %d)", a, b)
	}
	checkLines(t, "without ssh", mustFile(t, renderExample(t, "gateway-standalone"), nftPath), nil, []string{"ssh4_src"})
}

// R-SEC-17. TestSEC_RSEC17_NoGlobalNonlocalBind: HA sets ip_nonlocal_bind to 0 for both families and tcp_loose/be_liberal to 1; without HA tcp_loose is 0 and there is no be_liberal; nothing ever sets ip_nonlocal_bind to 1.
func TestSEC_RSEC17_NoGlobalNonlocalBind(t *testing.T) {
	const path = "/etc/sysctl.d/90-dmz.conf"
	ha := mustFile(t, renderExample(t, "gateway-ha-6in4"), path)
	checkLines(t, "ha", ha, []string{"net.ipv4.ip_nonlocal_bind = 0\n", "net.ipv6.ip_nonlocal_bind = 0\n", "-net.netfilter.nf_conntrack_tcp_be_liberal = 1\n", "-net.netfilter.nf_conntrack_tcp_loose = 1\n"}, []string{"ip_nonlocal_bind = 1"})
	std := mustFile(t, renderExample(t, "gateway-standalone"), path)
	checkLines(t, "standalone", std, []string{"-net.netfilter.nf_conntrack_tcp_loose = 0\n"}, []string{"ip_nonlocal_bind", "be_liberal", "tcp_loose = 1"})
}

// R-SEC-23. TestSEC_RSEC23_DhcpFollowsFirewall: Kea serves only the LAN zones that have dhcp in their effective to_local.
func TestSEC_RSEC23_DhcpFollowsFirewall(t *testing.T) {
	const path = "/etc/kea/kea-dhcp4.conf"
	base := mustFile(t, renderExample(t, "gateway-multi-lan"), path)
	checkLines(t, "example", base, []string{`"v20"`, `"v30"`}, nil)
	off := mustFile(t, renderMut(t, "gateway-multi-lan", [2]string{"to_local: [dhcp, icmp]", "to_local: [icmp]"}), path)
	checkLines(t, "guest without dhcp", off, []string{`"v20"`}, []string{`"v30"`, "10.30.0.100"})
}

// R-SEC-24. TestSEC_RSEC24_WanDhcpAnswers: on a DHCP WAN, answers are refused from loopback and the box's LAN networks, or accepted only from wan.dhcp_servers when set.
func TestSEC_RSEC24_WanDhcpAnswers(t *testing.T) {
	dhcp := [2]string{"  address: 203.0.113.2/29\n  gateway: 203.0.113.1\n", "  address: dhcp\n"}
	tests := []struct {
		name  string
		edits [][2]string
		want  string
	}{
		{"default", [][2]string{dhcp}, `iifname "wan0" ip saddr != 127.0.0.0/8 ip saddr != @lan_nets udp sport 67 udp dport 68 accept`},
		{"pinned servers", [][2]string{dhcp, {"  address: dhcp\n", "  address: dhcp\n  dhcp_servers: [198.51.100.1]\n"}}, `iifname "wan0" ip saddr { 198.51.100.1 } udp sport 67 udp dport 68 accept`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkLines(t, tc.name, mustFile(t, renderMut(t, "gateway-standalone", tc.edits...), nftPath), []string{tc.want}, nil)
		})
	}
}

// R-SEC-25. TestSEC_RSEC25_UnitHardening: the units that run dmz code are confined as far as their job allows; the VPN unit keeps its mount namespace.
func TestSEC_RSEC25_UnitHardening(t *testing.T) {
	tests := []struct {
		example, path string
		want, absent  []string
	}{
		{"gateway-6in4", "/etc/systemd/system/dmz-he-update.service",
			[]string{"NoNewPrivileges=yes\n", "CapabilityBoundingSet=CAP_NET_ADMIN\n", "ProtectSystem=strict\n", "StateDirectory=dmz\n", "ProtectHome=yes\n", "PrivateTmp=yes\n", "PrivateDevices=yes\n",
				"ProtectKernelTunables=yes\n", "ProtectKernelModules=yes\n", "ProtectControlGroups=yes\n", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n",
				"RestrictSUIDSGID=yes\n", "LockPersonality=yes\n"}, []string{"\nCapabilityBoundingSet=\n"}}, // report-62: it re-points the tunnel (R-HE-6 step 4)
		{"gateway-ha-shared-wan", "/etc/systemd/system/dmz-ha-guard.service",
			[]string{"NoNewPrivileges=yes\n", "ProtectClock=yes\n", "ProtectKernelLogs=yes\n", "ProtectKernelModules=yes\n", "ProtectControlGroups=yes\n", "ProtectHostname=yes\n",
				"RestrictRealtime=yes\n", "MemoryDenyWriteExecute=yes\n", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET\n", "SystemCallArchitectures=native\n", "ProtectHome=yes\n"},
			[]string{"\nCapabilityBoundingSet=\n"}},
		{"gateway-ha-vpn", "/etc/systemd/system/dmz-vpn@.service",
			[]string{"NoNewPrivileges=yes\n", "RestrictSUIDSGID=yes\n", "LockPersonality=yes\n"}, []string{"\nPrivateTmp", "\nProtectSystem=", "\nProtectHome"}},
		{"gateway-standalone", "/etc/systemd/system/dmz-nic-tune.service",
			[]string{"NoNewPrivileges=yes\n", "ProtectHome=yes\n", "RestrictSUIDSGID=yes\n", "LockPersonality=yes\n"}, nil},
	}
	for _, tc := range tests {
		t.Run(filepath.Base(tc.path), func(t *testing.T) {
			checkLines(t, tc.path, mustFile(t, renderExample(t, tc.example), tc.path), tc.want, tc.absent)
		})
	}
}

// R-SEC-19. TestSEC_RSEC19_DnsQueryLogOptIn: the query log is opt-in per LAN zone: only a zone with query_log gets "log = true" in the data file, the log namespace and its retention exist only when a zone logs, and the retention defaults to the longest zone setting.
func TestSEC_RSEC19_DnsQueryLogOptIn(t *testing.T) {
	const (
		data    = "/etc/dmz/dns-overrides.lua"
		dropin  = "/etc/systemd/system/dnsdist.service.d/dmz-logns.conf"
		journal = "/etc/systemd/journald@dmz-dns.conf"
	)
	p := renderExample(t, "gateway-dns")
	d := mustFile(t, p, data)
	if !strings.Contains(d, `["log"] = true`) || !strings.Contains(d, `["log"] = false`) {
		t.Errorf("the data file does not mark one zone logging and one not:\n%s", d)
	}
	checkLines(t, "dropin", mustFile(t, p, dropin), []string{"LogNamespace=dmz-dns\n"}, nil)
	checkLines(t, "journald", mustFile(t, p, journal), []string{"MaxRetentionSec=168h\n"}, []string{"SystemMaxUse"}) // dns.log.retain: 7d, no size cap

	// no zone logs: no namespace, no journald file, every zone "log = false"
	off := renderMut(t, "gateway-dns", [2]string{"query_log: true, ", ""})
	for _, path := range []string{dropin, journal} {
		if _, ok := fileText(off, path); ok {
			t.Errorf("%s is rendered although no zone logs", path)
		}
	}
	if strings.Contains(mustFile(t, off, data), `["log"] = true`) {
		t.Error("a zone logs although none asked for it")
	}

	// without dns.log.retain the longest query_log_retain of a logging zone applies
	checkLines(t, "default retention", mustFile(t, renderExample(t, "gateway-ha-vpn"), journal), []string{"MaxRetentionSec=336h\n"}, nil)
}

// R-API-8 (Q-API-1 = A): the service `api` in lan_to_local opens the API port on the LAN input chain, only when listed, never on the WAN side.
func TestAPI_RAPI8_ServiceOpensThePortOnTheLanOnly(t *testing.T) {
	const anchor = "lan_to_local: [ssh, dhcp, dns, icmp]"
	off := mustFile(t, renderMut(t, "gateway-6in4"), nftPath)
	if strings.Contains(off, "tcp dport 8443") {
		t.Errorf("the API port is open without the api service:\n%s", off)
	}
	on := mustFile(t, renderMut(t, "gateway-6in4", [2]string{anchor, "lan_to_local: [ssh, dhcp, dns, icmp, api]"}), nftPath)
	n := 0
	for _, l := range strings.Split(on, "\n") {
		if !strings.Contains(l, "tcp dport 8443 accept") {
			continue
		}
		n++
		if !strings.Contains(l, `iifname "`) || strings.Contains(l, "wan") && !strings.Contains(l, "lan") {
			t.Errorf("the API rule is not bound to a LAN interface: %s", l)
		}
	}
	if n != 1 {
		t.Errorf("want one API rule, got %d:\n%s", n, on)
	}
}
