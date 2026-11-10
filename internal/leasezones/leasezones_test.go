// SPDX-License-Identifier: GPL-2.0-only

package leasezones

import (
	"strings"
	"testing"
)

var tbl = &Table{Version: 1, Zones: []Zone{
	{Zone: "office", Domain: "office.example.net", Register: true, Networks: []string{"192.168.17.0/24", "192.168.18.0/24"}},
	{Zone: "guest", Domain: "guest.example.net", Register: false, Networks: []string{"192.168.88.0/24"}},
}, Fixed: []string{"nas.office.example.net."}}

// TestClassify_RDNSN2_RDNSN12 ports the Zig classify cases: normalisation, the label rule, dotted names, fixed names, zones by address.
func TestClassify_RDNSN2_RDNSN12(t *testing.T) {
	cases := []struct {
		name, host, ip, fqdn, why string
	}{
		{"lower-cased and trimmed", " PC1. ", "192.168.17.5", "pc1.office.example.net.", ""},
		{"second network of the zone", "pc1", "192.168.18.5", "pc1.office.example.net.", ""},
		{"fqdn under the zone domain", "laptop.office.example.net", "192.168.17.5", "laptop.office.example.net.", ""},
		{"dotted, not the zone domain", "laptop.other.net", "192.168.17.5", "", "not a single DNS label"},
		{"underscore", "my_pc", "192.168.17.5", "", "not a single DNS label"},
		{"leading hyphen", "-pc", "192.168.17.5", "", "not a single DNS label"},
		{"64 characters", strings.Repeat("a", 64), "192.168.17.5", "", "not a single DNS label"},
		{"63 characters", strings.Repeat("a", 63), "192.168.17.5", strings.Repeat("a", 63) + ".office.example.net.", ""},
		{"fixed name", "nas", "192.168.17.5", "", "that name is configured (reservation, override or the box)"},
		{"zone does not register", "pc1", "192.168.88.5", "", "its zone does not register lease names"},
		{"no zone has the address", "pc1", "10.0.0.5", "", "its zone does not register lease names"},
		{"bad address", "pc1", "not-an-ip", "", "bad address"},
		{"wpad is denied", "wpad", "192.168.17.5", "", "that name may not be claimed through DHCP"},
		{"case variant", "WpAd", "192.168.17.5", "", "that name may not be claimed through DHCP"},
		{"trailing dot", "isatap.", "192.168.17.5", "", "that name may not be claimed through DHCP"},
		{"fqdn under the zone domain", "localhost.office.example.net", "192.168.17.5", "", "that name may not be claimed through DHCP"},
		{"denied label with a foreign domain is no label", "wpad.evil.net", "192.168.17.5", "", "not a single DNS label"},
		{"look-alike is allowed", "wpad2", "192.168.17.5", "wpad2.office.example.net.", ""},
		{"no host name is silent", "", "192.168.17.5", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fqdn, _, why, ok := tbl.Classify(c.host, c.ip)
			if fqdn != c.fqdn || why != c.why || ok != (c.fqdn != "") {
				t.Errorf("got %q %q %v, want %q %q", fqdn, why, ok, c.fqdn, c.why)
			}
		})
	}
}

func TestNames_RDNSN2_LastCommittedWinsAndExpiry(t *testing.T) {
	const now = 1000
	ls := []Lease{
		{IP: "192.168.17.6", Hostname: "pc1", CLTT: 900, ValidLft: 3600},
		{IP: "192.168.17.5", Hostname: "pc1", CLTT: 800, ValidLft: 3600},
		{IP: "192.168.17.7", Hostname: "old", CLTT: 100, ValidLft: 100},             // expired
		{IP: "192.168.17.8", Hostname: "gone", CLTT: 900, ValidLft: 3600, State: 2}, // expired state
		{IP: "192.168.17.9", Hostname: "", CLTT: 900, ValidLft: 3600},               // nameless: silent
		{IP: "192.168.17.10", Hostname: "edge", CLTT: 900, ValidLft: 100},           // expiry == now: not active
	}
	names, skipped := tbl.Names(ls, now)
	if len(names) != 1 || names[0].IP != "192.168.17.6" {
		t.Fatalf("%+v", names)
	}
	if len(skipped) != 1 || skipped[0].IP != "192.168.17.5" || !strings.Contains(skipped[0].Why, "replaced by the later lease") {
		t.Fatalf("%+v", skipped)
	}
}

func TestParse_Table(t *testing.T) {
	good := tbl.JSON()
	if got, err := Parse([]byte(good)); err != nil || !got.Registers() || len(got.Zones) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	for _, bad := range []string{`{`, `{"version": 2}`, `{"version":1,"zones":[{"zone":"a","networks":["nope"]}]}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if (&Table{Version: 1, Zones: []Zone{{Zone: "a", Domain: "x", Register: false}}}).Registers() {
		t.Error("a zone that does not register")
	}
}
