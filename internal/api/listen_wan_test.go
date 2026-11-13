// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"net/netip"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestListen_RAPI8_RefusesWanAddressAllowsOtherPorts: a WAN-side address is refused whatever the port; a LAN address passes on any port (Q-API-1).
func TestListen_RAPI8_RefusesWanAddressAllowsOtherPorts(t *testing.T) {
	wan := []netip.Addr{netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::2")}
	cases := []struct {
		addr string
		ok   bool
	}{
		{"10.10.0.1:8443", true},
		{"10.10.0.1:9000", true},
		{"[fd5a::1]:443", true},
		{"203.0.113.2:8443", false},
		{"203.0.113.10:9000", false},
		{"[2001:db8::2]:8443", false},
		{"[::ffff:203.0.113.2]:8443", false},
	}
	for _, c := range cases {
		ip, err := CheckListenAddr(c.addr)
		if err != nil {
			t.Fatalf("%s: %v", c.addr, err)
		}
		err = CheckListenNotWAN(ip, wan)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.addr, err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "is a WAN address") {
			t.Errorf("%s: error text %q", c.addr, err)
		}
	}
}

// TestListen_RAPI8_WanSideAddrsFromTheModel: the primary and secondary WAN addresses count; the LAN address does not.
func TestListen_RAPI8_WanSideAddrsFromTheModel(t *testing.T) {
	d, err := config.Parse([]byte(`hostname: fw-a
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, address: 203.0.113.2/29, gateway: 203.0.113.1, secondary: [203.0.113.3/29]}
lan: {match: {mac: "aa:bb:cc:dd:ee:02"}, address: 10.10.0.1/24, dhcp: {range: 10.10.0.100 - 10.10.0.200}}
`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	got := WanSideAddrs(m)
	want := []netip.Addr{netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("WanSideAddrs = %v, want %v", got, want)
	}
}
