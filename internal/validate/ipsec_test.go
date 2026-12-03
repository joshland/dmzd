// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-IPSEC-3, R-IPSEC-4, Q-VPN-3. TestIPsec_RIPSEC4_Section: the top-level ipsec section needs schema 2, knows its keys, and refuses what R-IPSEC-4 names that the
// document can show: names, peers, the local endpoint, the auth style, weak proposals, empty or overlapping networks.
func TestIPsec_RIPSEC4_Section(t *testing.T) {
	const base = "schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0}\n"
	tun := func(extra string) string {
		return "ipsec:\n  tunnels:\n    - {name: site-b, peer: 198.51.100.7, auth: {psk_file: /etc/dmz/ipsec/b.psk}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24]" + extra + "}\n"
	}
	for _, tc := range []struct{ name, yml, want string }{
		{"valid", base + tun(""), ""},
		{"valid with namespace and proposals", base + tun(", namespace: sites, ike: aes256gcm16-prfsha384-ecp384, esp: [aes256gcm16], inbound: {default: deny}"), ""},
		{"certificate auth", base + "ipsec:\n  tunnels:\n    - {name: a, peer: vpn.example.net, auth: {cert: /c, key: /k, ca: /ca}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24]}\n", ""},
		{"schema 1 refused", "lan: {name: lan0}\nwan: {name: wan0}\n" + tun(""), "ipsec: needs schema_version: 2"},
		{"not a mapping", base + "ipsec: true\n", "ipsec: must be a mapping"},
		{"unknown section key", base + "ipsec: {peers: []}\n", "ipsec.peers: unknown key"},
		{"unknown tunnel key", base + tun(", mtu: 1400"), "ipsec.tunnels[0].mtu: unknown key"},
		{"bad name", base + strings.Replace(tun(""), "site-b", "Site_B", 1), "invalid tunnel name"},
		{"name too long for the interface", base + strings.Replace(tun(""), "site-b", "abcdefghijk", 1), "invalid tunnel name"},
		{"duplicate name", base + "ipsec:\n  tunnels:\n    - {name: a, peer: 192.0.2.1, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24]}\n    - {name: a, peer: 192.0.2.2, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.3.0.0/24]}\n", "already used by another IPsec tunnel"},
		{"bad peer", base + strings.Replace(tun(""), "198.51.100.7", "'not a host!'", 1), "ipsec.tunnels[0].peer: must be an address or a DNS name"},
		{"local vip without ha", base + tun(", local: vip"), "vip needs ha.enabled"},
		{"local wan without shared wan", base + tun(", local: wan"), "wan needs a shared-WAN pair"},
		{"local unknown", base + tun(", local: lan"), "must be node, vip or wan"},
		{"auth missing", base + "ipsec:\n  tunnels:\n    - {name: a, peer: 192.0.2.1, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24]}\n", "ipsec.tunnels[0].auth: is required"},
		{"auth relative path", base + strings.Replace(tun(""), "/etc/dmz/ipsec/b.psk", "b.psk", 1), "absolute file path"},
		{"auth both styles", base + strings.Replace(tun(""), "{psk_file: /etc/dmz/ipsec/b.psk}", "{psk_file: /p, cert: /c, key: /k, ca: /ca}", 1), "not both"},
		{"auth cert without ca", base + strings.Replace(tun(""), "{psk_file: /etc/dmz/ipsec/b.psk}", "{cert: /c, key: /k}", 1), "needs psk_file, or all of cert, key and ca"},
		{"weak proposal refused", base + tun(", ike: aes128-sha1-modp1024"), "weak suite"},
		{"weak proposal named in the override", base + tun(", ike: aes128-sha1-modp1024, weak_override: aes128-sha1-modp1024"), ""},
		{"empty peer networks", base + strings.Replace(tun(""), "[10.2.0.0/24]", "[]", 1), "must be a non-empty list of IPv4 networks"},
		{"host bits", base + strings.Replace(tun(""), "10.2.0.0/24", "10.2.0.5/24", 1), "host bits"},
		{"local and peer overlap", base + strings.Replace(tun(""), "[10.2.0.0/24]", "[10.1.0.0/25]", 1), "overlaps local_networks"},
		{"overlap in the same namespace", base + "ipsec:\n  tunnels:\n    - {name: a, peer: 192.0.2.1, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24], namespace: sites}\n    - {name: b, peer: 192.0.2.2, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/25], namespace: sites}\n", "of tunnel 'a' in the same namespace"},
		{"same networks in another namespace", base + "ipsec:\n  tunnels:\n    - {name: a, peer: 192.0.2.1, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24], namespace: one}\n    - {name: b, peer: 192.0.2.2, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24], namespace: two}\n", ""},
		{"bad namespace", base + tun(", namespace: Sites"), "invalid namespace name"},
		{"inbound default", base + tun(", inbound: {default: maybe}"), "must be 'allow' or 'deny'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkIPsec(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestIPsec_RIPSEC4_ReachesValidate: the section is checked by Validate itself, and the top-level key is known.
func TestIPsec_RIPSEC4_ReachesValidate(t *testing.T) {
	doc, err := config.Parse([]byte("schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0}\nipsec: {tunnels: [{name: a}]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Validate(doc), "; ")
	if strings.Contains(got, "unknown key") && strings.Contains(got, "ipsec:") || !strings.Contains(got, "ipsec.tunnels[0].peer: is required") {
		t.Errorf("got %q", got)
	}
}

// R-FW-42, Q-FW-18. TestHoldStrict_RFW42_Validation: firewall.hold_strict is a boolean, needs schema 2 and hold_ssh lan.
func TestHoldStrict_RFW42_Validation(t *testing.T) {
	const v2 = "schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0}\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"strict", v2 + "firewall: {hold_strict: true}\n", ""},
		{"off", v2 + "firewall: {hold_strict: false, hold_ssh: all}\n", ""},
		{"not a bool", v2 + "firewall: {hold_strict: yes please}\n", "firewall.hold_strict: must be true or false"},
		{"with all", v2 + "firewall: {hold_strict: true, hold_ssh: all}\n", "needs hold_ssh: lan"},
		{"with none", v2 + "firewall: {hold_strict: true, hold_ssh: none}\n", "needs hold_ssh: lan"},
		{"schema 1", "lan: {name: lan0}\nwan: {name: wan0}\nfirewall: {hold_strict: true}\n", "needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "; ")
			if tc.want == "" && strings.Contains(got, "hold_strict") || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
