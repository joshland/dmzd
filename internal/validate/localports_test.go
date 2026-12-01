// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLocalPorts_RFW41_Validation: firewall.local_ports takes tcp or udp, a port or range, IPv4 `from` networks and known zone names; it refuses
// duplicates, ports dmzd serves itself, and tcp/22 where the zone already has the ssh service (R-FW-41).
func TestLocalPorts_RFW41_Validation(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {name: wan0, address: 203.0.113.2/29}\n" +
		"lan:\n  - {name: office, link: lan0, address: 10.20.0.2/24}\n  - {name: guest, link: lan1, address: 10.30.0.2/24, to_local: [dhcp, dns]}\n"
	fw := func(lt, entries string) string {
		return base + "firewall:\n  lan_to_local: " + lt + "\n  local_ports:\n" + entries
	}
	ssh := "[ssh, dhcp, dns, icmp]"
	for _, tc := range []struct{ name, yml, want string }{
		{"a port", fw(ssh, "    - {proto: tcp, port: 8080}\n"), ""},
		{"a range with from and zones", fw(ssh, "    - {proto: udp, port: 161-162, from: [10.20.0.0/28], zones: [office], comment: snmp}\n"), ""},
		{"same port, other sources", fw(ssh, "    - {proto: tcp, port: 80, from: [10.20.0.0/28]}\n    - {proto: tcp, port: 80, from: [10.20.0.16/28]}\n"), ""},
		{"ssh limited, ssh service off", fw("[dhcp, dns, icmp]", "    - {proto: tcp, port: 22, from: [10.20.0.0/28]}\n"), ""},
		{"ssh in a zone that has no ssh service", fw(ssh, "    - {proto: tcp, port: 22, zones: [guest]}\n"), ""},
		{"bad proto", fw(ssh, "    - {proto: icmp, port: 80}\n"), "local_ports[0].proto: must be tcp or udp"},
		{"port 0", fw(ssh, "    - {proto: tcp, port: 0}\n"), "local_ports[0].port: must be an integer 1-65535"},
		{"port too big", fw(ssh, "    - {proto: tcp, port: 70000}\n"), "local_ports[0].port: must be an integer 1-65535"},
		{"backwards range", fw(ssh, "    - {proto: tcp, port: 90-80}\n"), "local_ports[0].port: must be an integer 1-65535"},
		{"bad from", fw(ssh, "    - {proto: tcp, port: 80, from: [nonsense]}\n"), "local_ports[0].from"},
		{"empty from", fw(ssh, "    - {proto: tcp, port: 80, from: []}\n"), "local_ports[0].from: must be a non-empty list"},
		{"unknown zone", fw(ssh, "    - {proto: tcp, port: 80, zones: [dmz]}\n"), "'dmz' is not a LAN zone (zones: office, guest)"},
		{"duplicate", fw(ssh, "    - {proto: tcp, port: 80}\n    - {proto: tcp, port: 80}\n"), "local_ports[1]: duplicate of an earlier entry"},
		{"dns is a service", fw(ssh, "    - {proto: udp, port: 53}\n"), "udp/53 is served by dmzd itself: use the 'dns' service"},
		{"the api port inside a range", fw(ssh, "    - {proto: tcp, port: 8000-9000}\n"), "tcp/8443 is served by dmzd itself: use the 'api' service"},
		{"ssh already served", fw(ssh, "    - {proto: tcp, port: 22, from: [10.20.0.0/28]}\n"), "tcp/22 is served by the 'ssh' service of zone office"},
		{"unknown key", fw(ssh, "    - {proto: tcp, port: 80, to: 1}\n"), "local_ports[0].to: unknown key"},
		{"not a list", base + "firewall:\n  local_ports: yes\n", "firewall.local_ports: must be a list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range Validate(doc) {
				if strings.Contains(e, "local_ports") || strings.Contains(e, "'dmz'") || strings.Contains(e, "tcp/") || strings.Contains(e, "udp/") {
					got = append(got, e)
				}
			}
			joined := strings.Join(got, "; ")
			if tc.want == "" && joined != "" || !strings.Contains(joined, tc.want) {
				t.Errorf("want %q, got %q", tc.want, joined)
			}
		})
	}
}
