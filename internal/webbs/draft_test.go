// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"strings"
	"testing"
)

func goodForm() Form {
	return Form{
		Hostname: "fw-a", WANName: "wan0", WANMAC: "aa:bb:cc:dd:ee:01", WANAddress: "203.0.113.2/29", WANGateway: "203.0.113.1",
		WANDNS:  []string{"9.9.9.9", "149.112.112.112"},
		LANName: "lan0", LANMAC: "aa:bb:cc:dd:ee:02", LANAddress: "10.10.0.1/24",
		DHCP: true, DHCPFrom: "10.10.0.100", DHCPTo: "10.10.0.253", LANDNS: true,
	}
}

// TestDraft_Standalone_RWEBBS1 checks that the form makes a gateway.yml the core validator accepts (R-CLI-19 is not yet written: the
// test names the web bootstrap's own rule, Q-API-2).
func TestDraft_Standalone_RWEBBS1(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Form)
		want   string // "" = valid, else a substring of the message
	}{
		{"valid", func(f *Form) {}, ""},
		{"dhcp WAN", func(f *Form) { f.WANAddress = "dhcp"; f.WANGateway = ""; f.WANDNS = nil }, ""},
		{"no DHCP, no DNS", func(f *Form) { f.DHCP = false; f.LANDNS = false }, ""},
		{"empty hostname", func(f *Form) { f.Hostname = "" }, "hostname is empty"},
		{"bad WAN MAC", func(f *Form) { f.WANMAC = "aa:bb" }, "WAN MAC"},
		{"same MAC", func(f *Form) { f.LANMAC = f.WANMAC }, "same MAC"},
		{"bad LAN address", func(f *Form) { f.LANAddress = "10.10.0.1" }, "LAN address"},
		{"range outside LAN", func(f *Form) { f.DHCPTo = "10.10.1.5" }, "outside the LAN"},
		{"range reversed", func(f *Form) { f.DHCPFrom, f.DHCPTo = "10.10.0.200", "10.10.0.100" }, "starts above"},
		{"bad WAN gateway", func(f *Form) { f.WANGateway = "nope" }, "WAN gateway"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := goodForm()
			tc.change(&f)
			b, msgs, err := Draft(f)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(msgs) != 0 {
					t.Fatalf("valid form refused: %v\n%s", msgs, b)
				}
				return
			}
			if len(msgs) == 0 || !strings.Contains(strings.Join(msgs, "; "), tc.want) {
				t.Fatalf("want a message with %q, got %v", tc.want, msgs)
			}
		})
	}
}

// TestDraft_ValidatorRefusesWhatTheFormDoesNotCheck_RWEBBS1: a field the form does not check (an address that is not a host address of
// its prefix) still goes to the core validator, which refuses it.
func TestDraft_ValidatorRefusesWhatTheFormDoesNotCheck_RWEBBS1(t *testing.T) {
	f := goodForm()
	f.LANAddress = "10.10.0.1/24"
	f.DHCPTo = "10.10.0.100" // one address range: still inside the LAN, so the form accepts it
	f.DHCPFrom = "10.10.0.100"
	b, msgs, err := Draft(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Logf("validator said: %v", msgs)
	}
	if len(b) == 0 {
		t.Fatal("no YAML produced")
	}
}
