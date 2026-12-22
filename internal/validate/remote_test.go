// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// remoteDoc is the standalone example (lan 10.10.0.1/24, wan 203.0.113.2/29, a port forward to 10.10.0.10) as a schema 2 document with the given lines added to the lan zone
// and the given lines appended at the top level.
func remoteDoc(t *testing.T, v2 bool, lanLines, tail string) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "  domain: lan.example.net\n") {
		t.Fatal("example changed")
	}
	s = strings.Replace(s, "  domain: lan.example.net\n", "  domain: lan.example.net\n"+lanLines, 1)
	if v2 {
		s += "\nschema_version: 2\n"
	}
	return s + tail
}

func remoteErrs(t *testing.T, text string) string {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(Validate(doc), "\n")
}

// R-VAL-443, R-NAT-7 (Q-FW-13, Q-RTG-9). TestRemoteNetworks_RVAL443_Section: what lan.remote_networks may contain and the error each mistake gets.
func TestRemoteNetworks_RVAL443_Section(t *testing.T) {
	rn := func(items string) string { return "  remote_networks: " + items + "\n" }
	cases := []struct {
		name  string
		v2    bool
		lines string
		tail  string
		want  string // "" = valid
	}{
		{"valid", true, rn("[10.40.0.0/16, 10.50.1.0/24]"), "", ""},
		{"valid host route", true, rn("[10.40.0.7/32]"), "", ""},
		{"schema 1", false, rn("[10.40.0.0/16]"), "", "lan.remote_networks: needs schema_version: 2 (R-NAT-7)"},
		{"empty list", true, rn("[]"), "", "lan.remote_networks: must be a non-empty list of IPv4 networks"},
		{"not a list", true, rn("10.40.0.0/16"), "", "lan.remote_networks: must be a non-empty list of IPv4 networks"},
		{"entry not a string", true, rn("[{to: 10.40.0.0/16}]"), "", "lan.remote_networks[0]: must be an IPv4 network such as 10.40.0.0/16"},
		{"host bits", true, rn("[10.40.0.5/16]"), "", "lan.remote_networks[0]:"},
		{"v6", true, rn("['fd00::/64']"), "", "lan.remote_networks[0]:"},
		{"too wide", true, rn("[10.0.0.0/7]"), "", "the prefix length must be from 8 to 32"},
		{"in 0/8", true, rn("[0.1.0.0/16]"), "", "must not be in 0.0.0.0/8"},
		{"loopback", true, rn("[127.9.0.0/24]"), "", "must not be in 127.0.0.0/8"},
		{"link local", true, rn("[169.254.1.0/24]"), "", "must not be in 169.254.0.0/16"},
		{"multicast", true, rn("[224.1.0.0/24]"), "", "must be a unicast network"},
		// Q-RTG-9: an envelope may hold the box's own networks, a route and a relay subnet (they are carved out of it), never sit inside or equal one
		{"envelope holds the zone", true, rn("[10.0.0.0/8]"), "", ""},
		{"envelope holds the wan", true, rn("[203.0.113.0/24]"), "", ""},
		{"envelope holds a route", true, rn("[10.40.0.0/16]"), "routes:\n  - {to: 10.40.1.0/24, via: 10.10.0.9}\n", ""},
		{"envelope holds a relay subnet", true, rn("[10.60.0.0/16]"), "", ""},
		{"inside the zone", true, rn("[10.10.0.0/25]"), "", "10.10.0.0/25 overlaps the LAN zone lan0 (10.10.0.0/24)"},
		{"equal to the zone", true, rn("[10.10.0.0/24]"), "", "10.10.0.0/24 overlaps the LAN zone lan0 (10.10.0.0/24)"},
		{"inside the wan", true, rn("[203.0.113.0/30]"), "", "overlaps wan.address network (203.0.113.0/29)"},
		{"inside a route", true, rn("[10.40.1.0/25]"), "routes:\n  - {to: 10.40.1.0/24, via: 10.10.0.9}\n", "10.40.1.0/25 overlaps routes[0] (10.40.1.0/24)"},
		{"overlaps another remote network", true, rn("[10.40.0.0/16, 10.40.9.0/24]"), "", "lan.remote_networks[1]: 10.40.9.0/24 overlaps lan.remote_networks[0] (10.40.0.0/16)"},
		{"equal to a relay subnet of its zone", true, rn("[10.60.1.0/24]"), "", ""}, // Q-VAL-11: accepted
		{"the same twice", true, rn("[10.40.0.0/16, 10.40.0.0/16]"), "", "lan.remote_networks[1]: 10.40.0.0/16 overlaps lan.remote_networks[0] (10.40.0.0/16)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := remoteDoc(t, c.v2, c.lines, c.tail)
			if c.name == "envelope holds a relay subnet" || c.name == "equal to a relay subnet of its zone" { // the example's dhcp block gets a relay subnet inside the remote network
				text = strings.Replace(text, "    lease_time: 3600\n", "    lease_time: 3600\n    relay_subnets:\n      - {subnet: 10.60.1.0/24, range: 10.60.1.10 - 10.60.1.250, via: 10.10.0.9}\n", 1)
			}
			errs := remoteErrs(t, text)
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// R-VAL-443. TestRemoteNetworks_RVAL443_CountLimit: more than 256 remote networks in a document is refused with the count in the message; 256 are accepted.
func TestRemoteNetworks_RVAL443_CountLimit(t *testing.T) {
	var parts []string
	for i := 0; i < 257; i++ {
		parts = append(parts, "11."+itoa(i%256)+"."+itoa(i/256)+".0/24")
	}
	if got := remoteErrs(t, remoteDoc(t, true, "  remote_networks: ["+strings.Join(parts[:256], ", ")+"]\n", "")); got != "" {
		t.Errorf("256 remote networks must be accepted:\n%s", got)
	}
	if got := remoteErrs(t, remoteDoc(t, true, "  remote_networks: ["+strings.Join(parts, ", ")+"]\n", "")); !strings.Contains(got, "257 remote networks in all, at most 256 (R-VAL-443)") {
		t.Errorf("257 remote networks must be refused with the count:\n%s", got)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}

// R-NAT-7: a port forward may target a host on a remote network or a relay subnet, and a SNAT may name an address or subnet on one (Q-FW-13); a target outside every one of them is still refused.
func TestRemoteNetworks_RNAT7_ForwardsAndSNATsMayNameHostsBehindTheRouter(t *testing.T) {
	base := remoteDoc(t, true, "  remote_networks: [10.40.0.0/16]\n", "")
	forward := func(to string) string {
		return strings.Replace(base, "{proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}", "{proto: tcp, port: 8443, to: "+to+", to_port: 443}", 1)
	}
	if got := remoteErrs(t, forward("10.40.0.10")); got != "" {
		t.Errorf("a forward to a host on a remote network must be accepted:\n%s", got)
	}
	if got := remoteErrs(t, forward("10.99.0.10")); !strings.Contains(got, "10.99.0.10 is outside the LAN 10.10.0.0/24") {
		t.Errorf("a forward to a host outside every network is still refused:\n%s", got)
	}
	withSNAT := strings.Replace(base, "firewall:\n", "firewall:\n  snat:\n    - {from: 10.40.0.0/24, wan_ip: 203.0.113.2}\n", 1)
	if got := remoteErrs(t, withSNAT); strings.Contains(got, "is not inside a LAN network") {
		t.Errorf("a SNAT of a subnet on a remote network must be accepted:\n%s", got)
	}
	outside := strings.Replace(base, "firewall:\n", "firewall:\n  snat:\n    - {from: 10.77.0.0/24, wan_ip: 203.0.113.2}\n", 1)
	if got := remoteErrs(t, outside); !strings.Contains(got, "10.77.0.0/24 is not inside a LAN network") {
		t.Errorf("a SNAT of a subnet outside every network is still refused:\n%s", got)
	}
}

// Q-RTG-9: the mapping form's allow is the same envelope; two zones' envelopes still may not overlap.
func TestRemoteNetworks_QRTG9_EnvelopeOverTheZone(t *testing.T) {
	ok := remoteErrs(t, remoteDoc(t, true, "  remote_networks:\n    allow: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]\n    deny: [10.99.0.0/16]\n", ""))
	if ok != "" {
		t.Errorf("the private-space envelope over the zone must validate:\n%s", ok)
	}
	two := remoteErrs(t, remoteDoc(t, true, "  remote_networks: [10.0.0.0/8, 10.40.0.0/16]\n", ""))
	if !strings.Contains(two, "lan.remote_networks[1]: 10.40.0.0/16 overlaps lan.remote_networks[0] (10.0.0.0/8)") {
		t.Errorf("a remote network inside another must still be refused:\n%s", two)
	}
}
