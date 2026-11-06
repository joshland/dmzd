// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// natDoc is the standalone example with the port forward line replaced by pf (lines of port_forwards), a snat list (lines, or
// none when empty) inserted before port_forwards, and schema_version 2 when v2.
func natDoc(t testing.TB, v2 bool, pf, snat string) string {
	t.Helper()
	const fwd = "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n"
	base := routesBase(t)
	if !strings.Contains(base, fwd) {
		t.Fatal("the example lost its port forward line")
	}
	s := strings.Replace(base, fwd, pf, 1)
	if snat != "" {
		s = strings.Replace(s, "  port_forwards:\n", "  snat:\n"+snat+"  port_forwards:\n", 1)
	}
	if v2 {
		s += "\nschema_version: 2\n"
	}
	return s
}

func natErrs(t testing.TB, text string) string {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(Validate(doc), "; ")
}

// TestNAT_RNAT1_From covers `from` on a port forward: a v2 list of IPv4 CIDRs, refused in v1.
func TestNAT_RNAT1_From(t *testing.T) {
	const pfOK = "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [203.0.113.10/32, 198.51.100.0/24]}\n"
	for _, tc := range []struct {
		name string
		v2   bool
		pf   string
		want string
	}{
		{"v2 list of CIDRs", true, pfOK, ""},
		{"a bare host is a host", true, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [203.0.113.10]}\n", ""},
		{"v1 refused", false, pfOK, "firewall.port_forwards[0].from: needs schema_version: 2"},
		{"not a list", true, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: 203.0.113.10/32}\n", "firewall.port_forwards[0].from: must be a non-empty list of IPv4 CIDRs"},
		{"empty list", true, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: []}\n", "firewall.port_forwards[0].from: must be a non-empty list of IPv4 CIDRs"},
		{"bad CIDR", true, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [198.51.100.1/24]}\n", "firewall.port_forwards[0].from[0]: 198.51.100.1/24 has host bits set"},
		{"unknown key still refused", true, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, sources: [1.2.3.4]}\n", "firewall.port_forwards[0].sources: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := natErrs(t, natDoc(t, tc.v2, tc.pf, ""))
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestNAT_RNAT1_FromDuplicates: forwards on one port are duplicates only for the same sources.
func TestNAT_RNAT1_FromDuplicates(t *testing.T) {
	for _, tc := range []struct {
		name, pf, want string
	}{
		{"same port, different sources", "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [203.0.113.10/32]}\n    - {proto: tcp, port: 443, to: 10.10.0.11, from: [198.51.100.7/32]}\n", ""},
		{"same port, same sources", "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [203.0.113.10/32]}\n    - {proto: tcp, port: 443, to: 10.10.0.11, from: [203.0.113.10/32]}\n", "duplicate forward for tcp/443"},
		{"open forward twice", "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n    - {proto: tcp, port: 443, to: 10.10.0.11}\n", "duplicate forward for tcp/443"},
		{"overlapping ranges, different sources", "    - {proto: tcp, port: '8000-8010', to: 10.10.0.10, from: [203.0.113.10/32]}\n    - {proto: tcp, port: '8005-8020', to: 10.10.0.11, from: [198.51.100.7/32]}\n", ""},
		{"overlapping ranges, same sources", "    - {proto: tcp, port: '8000-8010', to: 10.10.0.10, from: [203.0.113.10/32]}\n    - {proto: tcp, port: '8005-8020', to: 10.10.0.11, from: [203.0.113.10/32]}\n", "overlap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := natErrs(t, natDoc(t, true, tc.pf, ""))
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestNAT_RNAT2_SnatToAndFrom covers SNAT `to` (a destination CIDR) and `from` as a host or a network, refused in v1.
func TestNAT_RNAT2_SnatToAndFrom(t *testing.T) {
	fwd := "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n"
	for _, tc := range []struct {
		name string
		v2   bool
		snat string
		want string
	}{
		{"to a destination network", true, "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n", ""},
		{"from a network with to", true, "    - {from: 10.10.0.0/24, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n", ""},
		{"to with host bits", true, "    - {from: 10.10.0.20, to: 198.51.100.1/24, wan_ip: 203.0.113.2}\n", "firewall.snat[0].to: 198.51.100.1/24 has host bits set"},
		{"to is not a list", true, "    - {from: 10.10.0.20, to: [198.51.100.0/24], wan_ip: 203.0.113.2}\n", "firewall.snat[0].to"},
		{"v1 refused", false, "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n", "firewall.snat[0].to: needs schema_version: 2"},
		{"same source, other destination", true, "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n    - {from: 10.10.0.20, to: 192.0.2.0/24, wan_ip: 203.0.113.2}\n", ""},
		{"same source, same destination", true, "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n", "firewall.snat[1].from: 10.10.0.20/32 is already pinned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := natErrs(t, natDoc(t, tc.v2, fwd, tc.snat))
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestNAT_RNAT3_StaticPorts covers static_ports and ports on a SNAT rule (Q-FW-10).
func TestNAT_RNAT3_StaticPorts(t *testing.T) {
	fwd := "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n"
	for _, tc := range []struct {
		name string
		v2   bool
		snat string
		want string
	}{
		{"ports with static_ports", true, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: true, ports: [5060, '10000-20000']}\n", ""},
		{"static_ports for one host without ports", true, "    - {from: 10.10.0.20/32, wan_ip: 203.0.113.2, static_ports: true}\n", ""},
		{"static_ports for a network without ports", true, "    - {from: 10.10.0.0/24, wan_ip: 203.0.113.2, static_ports: true}\n", "firewall.snat[0].static_ports: needs ports (a list of ports or 'low-high' ranges) unless from is one host"},
		{"static_ports for a range without ports", true, "    - {from: '10.10.0.20-10.10.0.23', wan_ip: 203.0.113.2, static_ports: true}\n", "firewall.snat[0].static_ports: needs ports"},
		{"ports without static_ports", true, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, ports: [5060]}\n", "firewall.snat[0].ports: needs static_ports: true"},
		{"ports out of range", true, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: true, ports: [70000]}\n", "firewall.snat[0].ports: port 70000 out of range 1-65535"},
		{"ports not a list", true, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: true, ports: 5060}\n", "firewall.snat[0].ports: must be a non-empty list"},
		{"static_ports not a boolean", true, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: yes please}\n", "firewall.snat[0].static_ports: must be true or false"},
		{"v1 refused", false, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: true, ports: [5060]}\n", "firewall.snat[0].static_ports: needs schema_version: 2"},
		{"v1 ports refused", false, "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, ports: [5060]}\n", "firewall.snat[0].ports: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := natErrs(t, natDoc(t, tc.v2, fwd, tc.snat))
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestNAT_RNAT4_V1Keys: every v2 NAT key in a v1 document is refused, the others are unchanged.
func TestNAT_RNAT4_V1Keys(t *testing.T) {
	fwd := "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n"
	got := natErrs(t, natDoc(t, false, fwd, "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2, static_ports: true, ports: [5060]}\n"))
	for _, want := range []string{"firewall.snat[0].to: needs schema_version: 2", "firewall.snat[0].static_ports: needs schema_version: 2", "firewall.snat[0].ports: needs schema_version: 2"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, "unknown key") {
		t.Errorf("a v2 key is reported as unknown in v1: %q", got)
	}
}
