// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestPublish_RFW47_Validation: what firewall.publish takes and refuses (R-FW-47, R-VAL-459).
func TestPublish_RFW47_Validation(t *testing.T) {
	const ok = "{name: app.example.org, to: 10.20.0.10}"
	doc := func(rest string) string {
		return "schema_version: 2\nhostname: fw\nwan: {match: {name: eth0}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1, secondary: [203.0.113.3/29]}\n" +
			"lan: {match: {name: eth1}, name: lan0, address: 10.20.0.1/24, dhcp: {enabled: false}}\nfirewall:\n" + rest
	}
	one := func(hosts string) string {
		return doc("  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + hosts + "]}\n")
	}
	for _, tc := range []struct{ name, yml, want string }{
		{"one host", one(ok), ""},
		{"wildcard, ports, every key", doc("  publish:\n    - {wan_ip: 203.0.113.3, ports: [443, 32400], hosts: [{name: \"*.media.example.org\", to: 10.20.0.11, to_port: 32400, acme_port: 81, proxy_protocol: true}]}\n"), ""},
		{"two addresses, the same name", doc("  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n    - {wan_ip: 203.0.113.3, hosts: [" + ok + "]}\n"), ""},
		{"a forward on the other address", doc("  port_forwards: [{proto: tcp, port: 443, to: 10.20.0.9, wan_ip: 203.0.113.3}]\n  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n"), ""},
		{"udp 443 forwarded beside it", doc("  port_forwards: [{proto: udp, port: 443, to: 10.20.0.9}]\n  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n"), ""},
		{"not a list", doc("  publish: yes\n"), "firewall.publish: must be a list"},
		{"not our address", doc("  publish:\n    - {wan_ip: 203.0.113.5, hosts: [" + ok + "]}\n"), "203.0.113.5 is not a configured WAN address"},
		{"address twice", doc("  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n"), "one entry per address"},
		{"no hosts", doc("  publish:\n    - {wan_ip: 203.0.113.2}\n"), "hosts: must be a non-empty list"},
		{"port 80", doc("  publish:\n    - {wan_ip: 203.0.113.2, ports: [80], hosts: [" + ok + "]}\n"), "80 is not a TLS port"},
		{"port twice", doc("  publish:\n    - {wan_ip: 203.0.113.2, ports: [443, 443], hosts: [" + ok + "]}\n"), "443 is there twice"},
		{"port too big", doc("  publish:\n    - {wan_ip: 203.0.113.2, ports: [70000], hosts: [" + ok + "]}\n"), "must be integers 1-65535"},
		{"configuration injection", one("{name: \"a.example.org }\\n  bind :1\", to: 10.20.0.10}"), "must not contain a line break"},
		{"configuration injection on one line", one("{name: \"a.example.org } bind\", to: 10.20.0.10}"), "must be a DNS name"},
		{"one label", one("{name: localhost, to: 10.20.0.10}"), "must be a DNS name"},
		{"wildcard in the middle", one("{name: \"a.*.example.org\", to: 10.20.0.10}"), "must be a DNS name"},
		{"name twice, other case", one(ok + ", {name: APP.example.org, to: 10.20.0.11}"), "is there twice on this address"},
		{"server outside the LAN", one("{name: app.example.org, to: 10.99.0.1}"), "10.99.0.1 is outside the LAN"},
		{"bad acme_port", one("{name: app.example.org, to: 10.20.0.10, acme_port: 0}"), "acme_port: must be an integer"},
		{"unknown key", one("{name: app.example.org, to: 10.20.0.10, cert: x}"), "unknown key"},
		{"clash with a forward on every address", doc("  port_forwards: [{proto: tcp, port: 440-450, to: 10.20.0.9}]\n  publish:\n    - {wan_ip: 203.0.113.2, hosts: [" + ok + "]}\n"), "tcp/443 on 203.0.113.2 is already forwarded by firewall.port_forwards[0]"},
		{"clash on port 80", doc("  port_forwards: [{proto: tcp, port: 80, to: 10.20.0.9, wan_ip: 203.0.113.2}]\n  publish:\n    - {wan_ip: 203.0.113.2, hosts: [{name: app.example.org, to: 10.20.0.10, acme_port: 80}]}\n"), "tcp/80 on 203.0.113.2 is already forwarded"},
		{"schema 1", strings.Replace(one(ok), "schema_version: 2\n", "", 1), "firewall.publish: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(d), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestPublish_RFW50_NeverTheFirewallItself: a published server is never the firewall, its peer or a shared address: what they serve on the LAN (the API, the web
// page, ssh) would be open to the internet, because the proxy connects from the firewall itself.
func TestPublish_RFW50_NeverTheFirewallItself(t *testing.T) {
	doc := func(to string) string {
		return "schema_version: 2\nhostname: fw\nwan: {match: {name: eth0}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1}\n" +
			"lan:\n  - {match: {name: eth1}, name: lan0, address: 10.20.0.2/24, secondary: [10.21.0.2/24], dhcp: {enabled: false}}\n  - {match: {name: eth2}, name: lan1, address: 10.30.0.2/24, secondary: [10.31.0.2/24], dhcp: {enabled: false}}\n" +
			"ha:\n  role: primary\n  interface: {match: {name: eth3}, name: ha0, address: 10.255.0.1/30}\n  peer: 10.255.0.2\n  peer_lan: 10.20.0.3\n  vip: {lan: 10.20.0.1/24, wan: 203.0.113.4/29, secondary: [10.21.0.1/24], zones: {lan1: 10.30.0.1/24}}\n  vrid: 51\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n" +
			"firewall: {publish: [{wan_ip: 203.0.113.4, hosts: [{name: app.example.org, to: " + to + ", to_port: 8443}]}]}\n"
	}
	for to, own := range map[string]bool{
		"10.20.0.2": true, "10.21.0.2": true, "10.30.0.2": true, "10.31.0.2": true, // this node: the zones and their secondaries
		"10.20.0.3": true,                                       // the peer
		"10.20.0.1": true, "10.21.0.1": true, "10.30.0.1": true, // the shared addresses
		"10.20.0.0": true, "10.20.0.255": true,
		"10.20.0.10": false, "10.21.0.10": false, "10.30.0.10": false,
	} {
		d, err := config.Parse([]byte(doc(to)))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(Validate(d), "; ")
		if refused := strings.Contains(got, "hosts[0].to: "+to+" is an address of the firewall"); refused != own {
			t.Errorf("to %s: refused=%v, want %v: %s", to, refused, own, got)
		}
	}
}

// TestPublish_RFW50_HAPairNamesItsPeer: a VIP pair that publishes names the peer's own LAN address (ha.peer_lan), so it can be refused as a server (A
// published name to the peer would put its API on the internet); a wrong ha.peer_lan is refused as with advertise_peer. A split pair has no node LAN address
// and needs none.
func TestPublish_RFW50_HAPairNamesItsPeer(t *testing.T) {
	vip := func(peerLan string) string {
		pl := ""
		if peerLan != "" {
			pl = "  peer_lan: " + peerLan + "\n"
		}
		return "schema_version: 2\nhostname: fw\nwan: {match: {name: eth0}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1}\n" +
			"lan: {match: {name: eth1}, name: lan0, address: 10.20.0.2/24, dhcp: {enabled: false}}\n" +
			"ha:\n  enabled: true\n  role: primary\n  interface: {match: {name: eth3}, name: ha0, address: 10.255.0.1/30}\n  peer: 10.255.0.2\n" + pl +
			"  vip: {lan: 10.20.0.1/24, wan: 203.0.113.4/29}\n  vrid: 51\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n" +
			"firewall: {publish: [{wan_ip: 203.0.113.4, hosts: [{name: app.example.org, to: 10.20.0.10}]}]}\n"
	}
	split := strings.Replace(splitDoc, "  lan_to_wan: allow\n", "  lan_to_wan: allow\n  publish: [{wan_ip: 203.0.113.3, hosts: [{name: app.example.org, to: 10.30.0.20}]}]\n", 1)
	for _, c := range []struct{ name, doc, want string }{
		{"vip pair without peer_lan", vip(""), "ha.peer_lan: required with firewall.publish"},
		{"vip pair with peer_lan", vip("10.20.0.3"), ""},
		{"peer_lan outside the LAN", vip("10.99.0.3"), "ha.peer_lan: 10.99.0.3 is outside the LAN"},
		{"peer_lan is this node", vip("10.20.0.2"), "ha.peer_lan: same as this node's lan.address"},
		{"peer_lan is the VIP", vip("10.20.0.1"), "ha.peer_lan: same as ha.vip.lan"},
		{"split pair", split, ""},
	} {
		d, err := config.Parse([]byte(c.doc))
		if err != nil {
			t.Fatal(c.name, err)
		}
		got := strings.Join(Validate(d), "; ")
		switch {
		case c.want == "" && got != "":
			t.Errorf("%s: want no error, got %s", c.name, got)
		case c.want != "" && !strings.Contains(got, c.want):
			t.Errorf("%s: want %q, got %s", c.name, c.want, got)
		}
	}
}
