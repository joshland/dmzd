// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestSnippets_RCFG63_HATimingValidates is the snippet rule of docs/snippets/README.md for ha-timing.yml (a dmzd.yml part): merged with the node part of
// the shared-WAN example, whose own timing values it replaces, it validates with no warning.
func TestSnippets_RCFG63_HATimingValidates(t *testing.T) {
	ex, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(ex)
	if err != nil {
		t.Fatal(err)
	}
	snip, err := os.ReadFile(filepath.Join("..", "..", "docs", "snippets", "ha-timing.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(shared), "\nha_timing:"); i >= 0 { // the split put the example's own takeback delay there (it comes last): the snippet replaces it
		shared = shared[:i+1]
	}
	merged, warns, err := config.MergeWarn(node, append(shared, snip...))
	if err != nil {
		t.Fatalf("the snippet does not merge: %v", err)
	}
	doc, err := config.Parse(merged)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) > 0 {
		t.Errorf("warnings: %v", warns)
	}
	if !strings.Contains(string(merged), "pivot_min_interval: 5") {
		t.Errorf("the snippet's values are not in the merged document:\n%s", merged)
	}
	if errs := Validate(doc); len(errs) > 0 {
		t.Errorf("the snippet does not validate: %v", errs)
	}
}

// snippetPart is one snippet file of a TestSnippets_RCFG63_AllValidate row: which half of the pair it is (a node.yml part or a dmzd.yml part) and the base
// example's top-level keys it replaces (the base's own text for them is cut out before the snippet is appended).
type snippetPart struct {
	file  string
	node  bool
	strip []string
}

// stripTopLevel cuts the top-level key blocks named in keys out of a YAML text (a key's block runs to the next line that starts a top-level key).
func stripTopLevel(text []byte, keys ...string) []byte {
	var out []string
	skip := false
	for _, l := range strings.SplitAfter(string(text), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '#' && l[0] != '\n' && l[0] != '-' {
			skip = false
			for _, k := range keys {
				if strings.HasPrefix(l, k+":") {
					skip = true
				}
			}
		}
		if !skip {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, ""))
}

// TestSnippets_RCFG63_AllValidate is the snippet rule of docs/snippets/README.md for every snippet but ha-timing.yml (its own test above): each row merges the
// snippet (a node.yml part or a dmzd.yml part) into a schema 2 example, replacing the base sections it names, and the merged document must validate with no
// warning and carry the snippet's values. The R-ids are the requirements the snippet shows.
func TestSnippets_RCFG63_AllValidate(t *testing.T) {
	rows := []struct {
		name     string // the snippet(s) and the R-ids they show
		base     string // schema 2 example in reference/examples
		parts    []snippetPart
		contains []string // must be in the merged document
	}{
		{"time.yml R-TIME-2 R-TIME-17", "gateway-ipsec.yml", []snippetPart{{"time.yml", false, []string{"time"}}},
			[]string{"tz: Europe/Berlin", "pool: true", "nts: true"}},
		{"sync-block.yml R-HA-57", "gateway-ipsec-ha.yml", []snippetPart{{"sync-block.yml", false, []string{"sync"}}},
			[]string{"block: [firewall]", "reason: peer is on the new release"}},
		{"node-wan-static.yml R-CFG-58", "gateway-ipsec.yml", []snippetPart{{"node-wan-static.yml", true, []string{"hostname", "wan", "lan"}}},
			[]string{"address: 203.0.113.2/29", "secondary: [203.0.113.3/29]"}},
		{"node-wan-dhcp.yml R-CFG-58", "gateway-ipsec.yml", []snippetPart{{"node-wan-dhcp.yml", true, []string{"hostname", "wan", "lan"}}},
			[]string{"address: dhcp"}},
		{"node-multiwan.yml R-MWAN-1 R-MWAN-2", "gateway-ipsec.yml", []snippetPart{{"node-multiwan.yml", true, []string{"hostname", "wan", "lan"}}},
			[]string{"uplinks:", "tier: 2", "targets: [gateway, dhcp_dns]"}},
		{"node-interfaces.yml links-nic.yml R-NET-17", "gateway-ipsec.yml",
			[]snippetPart{{"node-interfaces.yml", true, nil}, {"links-nic.yml", true, []string{"links"}}, {"performance-nic.yml", false, []string{"performance"}}},
			[]string{"interfaces:", "addresses: [10.20.0.1/24", "via: 10.20.0.254", "link: trunk0"}},
		{"firewall-rules.yml node-two-zones.yml R-FW-52 R-FW-53 R-FW-54", "gateway-ipsec.yml",
			[]snippetPart{{"node-two-zones.yml", true, []string{"lan"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-rules.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"aliases:", "name: web_ports", "inside: [office, guest]", "from_ports: 1024-65535"}},
		{"firewall-aliases.yml R-FW-52 R-FW-53", "gateway-ipsec.yml",
			[]snippetPart{{"node-two-zones.yml", true, []string{"lan"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-aliases.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"name: rfc1918", "type: port", "voip_ports", "inside: [office, guest]", "2001:db8:20::53"}},
		{"firewall-allows.yml R-FW-54 R-FW-55", "gateway-ipsec.yml",
			[]snippetPart{{"node-two-zones.yml", true, []string{"lan"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-allows.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"lan_to_wan: deny", "to: self", "from: admin_ips", "proto: icmp", "[631, 9100]"}},
		{"firewall-blocks.yml R-FW-54 R-FW-55", "gateway-ipsec.yml",
			[]snippetPart{{"node-two-zones.yml", true, []string{"lan"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-blocks.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"action: reject", "from: bad_nets", "enabled: false", "to: \"!10.20.0.1\""}},
		{"node-ha-vip.yml ha-shared.yml R-CFG-58 R-CFG-66", "gateway-ipsec-ha.yml", []snippetPart{{"node-ha-vip.yml", true, []string{"ha"}}, {"ha-shared.yml", false, []string{"ha_shared"}}},
			[]string{"vip:", "lan: 10.10.0.254/24", "preempt: true"}},
		{"node-ha-split.yml R-SPLIT-1 R-SPLIT-2", "gateway-ipsec-ha.yml", []snippetPart{{"node-ha-split.yml", true, []string{"wan", "lan", "ha"}}, {"dhcp-zone.yml", false, []string{"zones", "ipsec"}}, {"ha-shared-split.yml", false, []string{"ha_shared"}}},
			[]string{"mode: split", "name: b", "network: 10.10.0.0/24", "vrid: 20"}},
		{"dhcp-zone.yml R-CFG-62 R-TIME-8", "gateway-ipsec.yml", []snippetPart{{"dhcp-zone.yml", false, []string{"zones"}}},
			[]string{"lab-pc", "ntp_servers: [192.0.2.10]", "lease_time: 3600", "boot_file: pxelinux.0", "tftp_server: 10.20.1.5"}},
		{"node-two-zones.yml dhcp-two-zones.yml firewall-zones.yml R-CFG-58 R-CFG-22", "gateway-ipsec.yml",
			[]snippetPart{{"node-two-zones.yml", true, []string{"lan"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-zones.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"name: guest", "between_zones: deny", "to: guest, action: allow"}},
		{"nat.yml R-NAT-11", "gateway-ipsec.yml", []snippetPart{{"nat.yml", false, []string{"firewall"}}},
			[]string{"action: snat, address: 203.0.113.2", "action: none"}},
		{"publish.yml R-FW-47", "gateway-ipsec.yml", []snippetPart{{"publish.yml", false, []string{"firewall"}}},
			[]string{"wan_ip: 203.0.113.2", "acme_port: 80", "proxy_protocol: true"}},
		{"port-forward.yml Q-FW-17", "gateway-ipsec.yml", []snippetPart{{"port-forward.yml", false, []string{"firewall"}}},
			[]string{"wan_ip: 203.0.113.2"}},
		{"firewall-basic.yml R-FW-6 R-FW-41 R-FW-42", "gateway-ipsec.yml", []snippetPart{{"firewall-basic.yml", false, []string{"firewall"}}},
			[]string{"hold_ssh: lan", "local_ports:"}},
		{"dns.yml R-DNS", "gateway-ipsec.yml", []snippetPart{{"dns.yml", false, []string{"dns"}}},
			[]string{"mode: forward", "nas.example.net", "action: nxdomain"}},
		{"routes.yml R-RT-1", "gateway-ipsec.yml", []snippetPart{{"routes.yml", false, []string{"routes"}}},
			[]string{"to: 10.50.0.0/24", "metric: 100", "name: lab printers"}},
		{"ipsec-tunnel.yml R-IPSEC-3", "gateway-ipsec.yml", []snippetPart{{"ipsec-tunnel.yml", false, []string{"ipsec"}}},
			[]string{"psk_file: /etc/dmz/ipsec/hq.psk"}},
		{"routing-ospf.yml R-RTG-1", "gateway-ipsec.yml", []snippetPart{{"routing-ospf.yml", false, []string{"routing"}}},
			[]string{"key_file: /etc/dmz/ospf/lan0.key", "export: ospf-out"}},
		{"routing-filters.yml R-RTG-1 R-RTG-6", "gateway-ipsec.yml", []snippetPart{{"routing-filters.yml", false, []string{"routing"}}},
			[]string{"ge: 16, le: 24", "import: core-in", "export_routes: true"}},
		{"bgp-upstream.yml R-RTG-2 R-RTG-15 R-RTG-16", "gateway-ipsec.yml", []snippetPart{{"bgp-upstream.yml", false, []string{"routing"}}},
			[]string{"allow_default: true", "multihop: 2", "via: lan0"}},
		{"bgp-ha.yml R-RTG-8 R-RTG-6", "gateway-ipsec-ha.yml", []snippetPart{{"bgp-ha.yml", false, []string{"routing"}}},
			[]string{"standby_prepend: 3", "next_hop: vip"}},
		{"logging-ship.yml R-LOG-15", "gateway-ipsec.yml", []snippetPart{{"logging-ship.yml", false, []string{"logging"}}},
			[]string{"buffer_mb: 256", "tenant: site-a"}},
		{"links-vlan.yml node-vlan-zones.yml R-LINK-2 R-CFG-58 Q-CFG-17", "gateway-ipsec.yml",
			[]snippetPart{{"node-vlan-zones.yml", true, []string{"lan"}}, {"links-vlan.yml", true, []string{"links"}}, {"dhcp-two-zones.yml", false, []string{"zones", "ipsec"}}, {"firewall-zones.yml", false, []string{"firewall", "ipsec"}}},
			[]string{"kind: vlan, parent: trunk0, id: 20", "link: v30"}},
		{"node-secondary-addresses.yml R-CFG-58", "gateway-ipsec.yml", []snippetPart{{"node-secondary-addresses.yml", true, []string{"hostname", "wan", "lan"}}},
			[]string{"secondary: [203.0.113.3/29, 203.0.113.5/29]", "10.11.0.1/24"}},
		{"logging-vector-loki.yml R-LOG-13 R-LOG-15", "gateway-ipsec.yml", []snippetPart{{"logging-vector-loki.yml", false, []string{"logging"}}},
			[]string{"credentials_file: /etc/dmz/loki.cred", "buffer_mb: 512"}},
		{"links-nic.yml performance-nic.yml R-NET-16 R-LINK-3 Q-CFG-17", "gateway-ipsec.yml", []snippetPart{{"links-nic.yml", true, []string{"links"}}, {"performance-nic.yml", false, []string{"performance"}}},
			[]string{"mtu: 9000", "lro: false", "ring: {rx: 4096, tx: 4096}"}},
		{"node-remote-networks.yml remote-networks.yml R-CFG-53 R-RTG-15 Q-RTG-9", "gateway-ipsec.yml",
			[]snippetPart{{"node-remote-networks.yml", true, []string{"lan"}}, {"remote-networks.yml", false, []string{"firewall", "ipsec", "routes", "routing", "zones"}}},
			[]string{"allow: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]", "learn: bgp", "to: 10.40.0.10", "from: 10.50.0.0/16", "to: 10.88.0.0/16"}},
		{"vpn-remote-access.yml R-VPN-1 R-VPN-4 R-VPN-16", "gateway-ipsec.yml", []snippetPart{{"vpn-remote-access.yml", false, []string{"vpn", "ipsec"}}},
			[]string{"endpoint: vpn.example.net:51820", "client_isolation: true", "to: internet"}},
		{"metrics-api.yml R-API-8 R-API-14", "gateway-ipsec.yml", []snippetPart{{"metrics-api.yml", false, []string{"api", "firewall"}}},
			[]string{"listen: 10.10.0.1:8443", "icmp, api]"}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			ex, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", r.base))
			if err != nil {
				t.Fatal(err)
			}
			node, shared, err := config.Split(ex)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range r.parts {
				snip, err := os.ReadFile(filepath.Join("..", "..", "docs", "snippets", p.file))
				if err != nil {
					t.Fatal(err)
				}
				if p.node {
					node = append(stripTopLevel(node, p.strip...), snip...)
				} else {
					shared = append(stripTopLevel(shared, p.strip...), snip...)
				}
			}
			merged, warns, err := config.MergeWarn(node, shared)
			if err != nil {
				t.Fatalf("the snippet does not merge: %v", err)
			}
			if len(warns) > 0 {
				t.Errorf("warnings: %v", warns)
			}
			for _, want := range r.contains {
				if !strings.Contains(string(merged), want) {
					t.Errorf("%q is not in the merged document:\n%s", want, merged)
				}
			}
			doc, err := config.Parse(merged)
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) > 0 {
				t.Errorf("the snippet does not validate: %v\n%s", errs, merged)
			}
			injectText(t, doc)
		})
	}
}

// TestSnippets_RRTG16_BGPNeighborAcceptValidates is the snippet rule for bgp-neighbor-accept.yml (a dmzd.yml part): appended to the standalone example (whose zone is
// 10.10.0.0/24) it validates; with the zone bound its header describes added to lan0 it still validates, and a bound that does not hold the snippet's accept: is refused
// naming both (R-RTG-15, R-RTG-16).
func TestSnippets_RRTG16_BGPNeighborAcceptValidates(t *testing.T) {
	ex, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	snip, err := os.ReadFile(filepath.Join("..", "..", "docs", "snippets", "bgp-neighbor-accept.yml"))
	if err != nil {
		t.Fatal(err)
	}
	bound := func(allow string) string {
		return strings.Replace(string(ex), "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  remote_networks:\n    allow: ["+allow+"]\n    deny: [10.23.0.0/16]\n    learn: bgp\n", 1)
	}
	for _, tc := range []struct {
		name, base, want string
	}{
		{"without a zone bound", string(ex), ""},
		{"with the bound of the snippet's header", bound("10.20.0.0/14"), ""},
		{"a bound that does not hold the accept set", bound("10.40.0.0/16"), "no entry overlaps the remote_networks allow set of zone lan0 (10.40.0.0/16)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.base + "\nschema_version: 2\n" + string(snip)))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
