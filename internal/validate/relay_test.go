// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// relayDoc is the standalone example (lan 10.10.0.1/24, wan 203.0.113.2/29) as a schema 2 document with the given lines added under lan.dhcp.
func relayDoc(t *testing.T, v2 bool, dhcpLines, tail string) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "    lease_time: 3600\n") {
		t.Fatal("example changed")
	}
	s = strings.Replace(s, "    lease_time: 3600\n", "    lease_time: 3600\n"+dhcpLines, 1)
	if v2 {
		s += "\nschema_version: 2\n"
	}
	return s + tail
}

const goodRelay = "    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}\n"

// R-VAL-442, R-DHCP-10, R-DHCP-11. TestRelay_RVAL442_Section: what a relay_subnets list may contain and the error each mistake gets (golden_errors is the owner's
// directory, so these cases are the error texts' tests).
func TestRelay_RVAL442_Section(t *testing.T) {
	one := func(entry string) string { return "    relay_subnets:\n      - " + entry + "\n" }
	cases := []struct {
		name  string
		v2    bool
		lines string
		tail  string
		want  string // "" = valid
	}{
		{"valid", true, goodRelay, "", ""},
		{"valid with options and gateway", true, one("{subnet: 10.201.0.0/22, range: 10.201.0.10 - 10.201.3.200, via: 10.10.0.9, gateway: 10.201.3.254, options: {dns_servers: [10.10.0.1], ntp_servers: [10.10.0.2], domain: far.example.net}}"), "", ""},
		{"schema 1", false, goodRelay, "", "lan.dhcp.relay_subnets: needs schema_version: 2 (R-DHCP-10)"},
		{"empty list", true, "    relay_subnets: []\n", "", "lan.dhcp.relay_subnets: must be a non-empty list of mappings"},
		{"entry not a mapping", true, "    relay_subnets: [10.1.0.0/24]\n", "", "lan.dhcp.relay_subnets[0]: must be a mapping"},
		{"unknown key", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, giaddr: 10.200.1.1}"), "", "lan.dhcp.relay_subnets[0].giaddr: unknown key"},
		{"no subnet", true, one("{range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}"), "", "lan.dhcp.relay_subnets[0].subnet: required"},
		{"subnet with host bits", true, one("{subnet: 10.200.1.5/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}"), "", "lan.dhcp.relay_subnets[0].subnet: 10.200.1.5/24 has host bits set"},
		{"subnet v6", true, one("{subnet: 'fd00::/64', range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}"), "", "lan.dhcp.relay_subnets[0].subnet: IPv4 only"},
		{"subnet too small", true, one("{subnet: 10.200.1.0/31, range: 10.200.1.0 - 10.200.1.1, via: 10.10.0.9}"), "", "the prefix length must be from 8 to 30"},
		{"subnet too big", true, one("{subnet: 10.0.0.0/7, range: 10.0.0.10 - 10.0.0.20, via: 10.10.0.9}"), "", "the prefix length must be from 8 to 30"},
		{"subnet in 0/8", true, one("{subnet: 0.1.0.0/16, range: 0.1.0.10 - 0.1.0.20, via: 10.10.0.9}"), "", "must not be in 0.0.0.0/8"},
		{"subnet loopback", true, one("{subnet: 127.9.0.0/24, range: 127.9.0.10 - 127.9.0.20, via: 10.10.0.9}"), "", "must not be in 127.0.0.0/8"},
		{"subnet multicast", true, one("{subnet: 224.1.0.0/24, range: 224.1.0.10 - 224.1.0.20, via: 10.10.0.9}"), "", "must be a unicast network"},
		{"overlaps the zone", true, one("{subnet: 10.10.0.0/16, range: 10.10.1.10 - 10.10.1.20, via: 10.10.0.9}"), "", "10.10.0.0/16 overlaps the LAN zone lan0 (10.10.0.0/24)"},
		{"overlaps the wan", true, one("{subnet: 203.0.113.0/24, range: 203.0.113.10 - 203.0.113.20, via: 10.10.0.9}"), "", "overlaps wan.address network (203.0.113.0/29)"},
		{"inside a route (Q-DHCP-7)", true, goodRelay, "routes:\n  - {to: 10.200.0.0/16, via: 10.10.0.5}\n", ""},
		{"around a route (Q-DHCP-7)", true, goodRelay, "routes:\n  - {to: 10.200.1.128/25, via: 10.10.0.5}\n", ""},
		{"the same prefix as a route", true, goodRelay, "routes:\n  - {to: 10.200.1.0/24, via: 10.10.0.5}\n", "10.200.1.0/24 is also the destination of routes[0]: one of the two routes must go"},
		{"overlaps another relay subnet", true, "    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}\n      - {subnet: 10.200.0.0/16, range: 10.200.2.10 - 10.200.2.20, via: 10.10.0.9}\n", "",
			"lan.dhcp.relay_subnets[1].subnet: 10.200.0.0/16 overlaps lan.dhcp.relay_subnets[0] (10.200.1.0/24)"},
		{"no range", true, one("{subnet: 10.200.1.0/24, via: 10.10.0.9}"), "", "lan.dhcp.relay_subnets[0].range: required"},
		{"range outside", true, one("{subnet: 10.200.1.0/24, range: 10.200.2.10 - 10.200.2.20, via: 10.10.0.9}"), "", "10.200.2.10 - 10.200.2.20 is outside 10.200.1.0/24"},
		{"range backwards", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.20 - 10.200.1.10, via: 10.10.0.9}"), "", "range start is after range end"},
		{"range holds the broadcast address", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.255, via: 10.10.0.9}"), "", "includes the network/broadcast address"},
		{"default gateway in the range", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.1 - 10.200.1.250, via: 10.10.0.9}"), "", "contains 10.200.1.1, the default gateway"},
		{"named gateway in the range", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, gateway: 10.200.1.100}"), "", "gateway: 10.200.1.100 is inside the range"},
		{"gateway outside", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, gateway: 10.9.9.9}"), "", "gateway: 10.9.9.9 is outside 10.200.1.0/24"},
		{"no via", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250}"), "", "lan.dhcp.relay_subnets[0].via: required"},
		{"via outside the zone", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.99.0.9}"), "", "via: 10.99.0.9 is not inside the LAN zone lan0"},
		{"via is the box", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.1}"), "", "via: is this node's own address"},
		{"options not a mapping", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: 5}"), "", "options: must be a mapping"},
		{"options unknown key", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: {mtu: 1400}}"), "", "options.mtu: unknown key"},
		{"dns_servers names", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: {dns_servers: [ns.example.net]}}"), "", "options.dns_servers[0]:"},
		{"ntp_servers empty", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: {ntp_servers: []}}"), "", "options.ntp_servers: must be a non-empty list"},
		{"bad domain", true, one("{subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: {domain: 'Not A Domain'}}"), "", "options.domain: must be a domain name"},
		{"dhcp off", true, "    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}\n", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := relayDoc(t, c.v2, c.lines, c.tail)
			if c.name == "dhcp off" {
				text = strings.Replace(text, "    enabled: true\n", "    enabled: false\n", 1)
				c.want = "lan.dhcp.relay_subnets: needs lan.dhcp.enabled"
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// R-VAL-442. TestRelay_RVAL442_CountLimit: more than 4096 relay subnets in a document is refused with the count in the message; 4096 are accepted.
func TestRelay_RVAL442_CountLimit(t *testing.T) {
	list := func(n int) string {
		var b strings.Builder
		b.WriteString("    relay_subnets:\n")
		for i := 0; i < n; i++ {
			// 10.<16..>.<j>.0/24: 4097 distinct /24s inside 11.0.0.0/8 and 12.0.0.0/8 stay clear of the example's zone and WAN
			a, c := 11+i/256, i%256
			fmt.Fprintf(&b, "      - {subnet: %d.%d.0.0/24, range: %d.%d.0.10 - %d.%d.0.20, via: 10.10.0.9}\n", a, c, a, c, a, c)
		}
		return b.String()
	}
	for _, tc := range []struct {
		n    int
		want string
	}{{4096, ""}, {4097, "4097 relay subnets in all, at most 4096"}} {
		doc, err := config.Parse([]byte(relayDoc(t, true, list(tc.n), "")))
		if err != nil {
			t.Fatal(err)
		}
		errs := strings.Join(Validate(doc), "\n")
		if tc.want == "" && errs != "" || tc.want != "" && !strings.Contains(errs, tc.want) {
			t.Errorf("%d subnets: errors:\n%.400s\nwant %q", tc.n, errs, tc.want)
		}
	}
}

// R-VAL-442. TestRelay_RVAL442_EveryZoneIsChecked: in a list of zones the entries carry the zone's index, the overlap check sees the other zones' networks, and the
// `via` has to be on the entry's own zone.
func TestRelay_RVAL442_EveryZoneIsChecked(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-multi-lan.yml")
	if err != nil {
		t.Fatal(err)
	}
	// zone 1 (guest, 10.30.0.0/24): a subnet on zone 0's network; a via that sits on zone 0; a good entry
	s := strings.Replace(string(b)+"\nschema_version: 2\n", "    dhcp: {enabled: true, range: 10.30.0.100 - 10.30.0.199, lease_time: 1800}\n",
		"    dhcp:\n      enabled: true\n      range: 10.30.0.100 - 10.30.0.199\n      relay_subnets:\n"+
			"        - {subnet: 10.20.0.0/25, range: 10.20.0.10 - 10.20.0.20, via: 10.30.0.9}\n"+
			"        - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.20, via: 10.20.0.9}\n"+
			"        - {subnet: 10.200.2.0/24, range: 10.200.2.10 - 10.200.2.20, via: 10.30.0.9}\n", 1)
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	errs := strings.Join(Validate(doc), "\n")
	for _, want := range []string{
		"lan[1].dhcp.relay_subnets[0].subnet: 10.20.0.0/25 overlaps the LAN zone office (10.20.0.0/24)",
		"lan[1].dhcp.relay_subnets[1].via: 10.20.0.9 is not inside the LAN zone guest",
	} {
		if !strings.Contains(errs, want) {
			t.Errorf("errors:\n%s\nwant %q", errs, want)
		}
	}
	if strings.Contains(errs, "relay_subnets[2]") {
		t.Errorf("the good entry has errors:\n%s", errs)
	}
}

// R-VAL-453, R-DHCP-13. TestRelay_RVAL453_ReservationInARelaySubnet: a reservation may sit in one of its zone's relay subnets, inside or outside its range
// (Q-DHCP-6), but not on that subnet's network and broadcast address or gateway; an address in neither the zone nor a relay subnet keeps R-VAL-214's error.
func TestRelay_RVAL453_ReservationInARelaySubnet(t *testing.T) {
	const printer = `      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.10.0.20}` + "\n"
	relays := goodRelay + "      - {subnet: 10.200.2.0/24, range: 10.200.2.100 - 10.200.2.200, via: 10.10.0.9, gateway: 10.200.2.254}\n"
	for _, c := range []struct{ name, relay, ip, want string }{
		{"in a relay subnet", relays, "10.200.2.21", ""},
		{"in a relay subnet, below its range", relays, "10.200.1.5", ""},
		{"in the relay range (Q-DHCP-6)", relays, "10.200.1.20", ""},
		{"the default relay gateway", relays, "10.200.1.1", "lan.dhcp.reservations[1].ip: 10.200.1.1 collides with the gateway of relay subnet 10.200.1.0/24"},
		{"a named relay gateway", relays, "10.200.2.254", "collides with the gateway of relay subnet 10.200.2.0/24"},
		{"the relay broadcast address", relays, "10.200.2.255", "is the network/broadcast address of relay subnet 10.200.2.0/24"},
		{"in no relay subnet", relays, "10.200.3.21", "lan.dhcp.reservations[1].ip: 10.200.3.21 is outside 10.10.0.0/24"},
		{"no relay subnets", "", "10.200.2.21", "lan.dhcp.reservations[1].ip: 10.200.2.21 is outside 10.10.0.0/24"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := relayDoc(t, true, c.relay, "")
			text = strings.Replace(text, printer, printer+`      - {hostname: ap, mac: "aa:bb:cc:00:00:02", ip: `+c.ip+"}\n", 1)
			if !strings.Contains(text, "hostname: ap") {
				t.Fatal("example changed")
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// R-DHCP-14 (Q-DHCP-6). TestReservations_RDHCP14_InsideTheRangeIsAccepted: a reservation inside the zone's dynamic range is valid (R-VAL-220 is gone); the
// other reservation checks stay.
func TestReservations_RDHCP14_InsideTheRangeIsAccepted(t *testing.T) {
	const printer = `      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.10.0.20}` + "\n"
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "    range: 10.10.0.100 - 10.10.0.253\n") || !strings.Contains(string(b), printer) {
		t.Fatal("example changed")
	}
	for _, c := range []struct{ name, ip, want string }{
		{"inside the range", "10.10.0.150", ""},
		{"the gateway address still collides", "10.10.0.1", "collides with the gateway address"},
		{"a duplicate still refused", "10.10.0.20", "already used by reservation 0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := strings.Replace(string(b), printer, printer+`      - {hostname: ap, mac: "aa:bb:cc:00:00:02", ip: `+c.ip+"}\n", 1)
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}
