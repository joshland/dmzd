// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"strings"
	"testing"
)

func standalone() Form {
	return Form{
		Topology: Standalone,
		Hostname: "fw-a", WANName: "wan0", WANMAC: "aa:bb:cc:dd:ee:01", WANAddress: "203.0.113.2/29", WANGateway: "203.0.113.1",
		WANDNS:  []string{"9.9.9.9", "149.112.112.112"},
		LANName: "lan0", LANMAC: "aa:bb:cc:dd:ee:02", LANAddress: "10.10.0.1/24",
		DHCP: true, DHCPFrom: "10.10.0.100", DHCPTo: "10.10.0.253", LANDNS: true,
	}
}

// vipHA is the primary of a static-VIP pair (the shape of reference/examples/gateway-ha-vpn.yml, without the VPN).
func vipHA() Form {
	f := standalone()
	f.Topology = VIPHA
	f.Role = "primary"
	f.HAMAC, f.HAName, f.HAAddr, f.HAPeer = "aa:bb:cc:dd:ee:03", "ha0", "192.168.255.1/30", "192.168.255.2"
	f.VIPWAN, f.VIPLAN, f.VRID = "203.0.113.3/29", "10.10.0.254/24", 10
	return f
}

// sharedHA is the primary of a shared-WAN pair (the shape of reference/examples/gateway-ha-shared-wan.yml).
func sharedHA() Form {
	f := standalone()
	f.Topology = SharedHA
	f.WANAddress, f.WANGateway, f.WANDNS = "dhcp", "", nil
	f.LANAddress, f.DHCPFrom, f.DHCPTo = "10.20.0.2/24", "10.20.0.100", "10.20.0.199"
	f.Role = "primary"
	f.HAMAC, f.HAName, f.HAAddr, f.HAPeer = "aa:bb:cc:dd:ee:03", "ha0", "192.168.255.1/30", "192.168.255.2"
	f.VIPLAN, f.VRID = "10.20.0.1/24", 10
	f.PeerLAN = "10.20.0.3"
	return f
}

// check runs a table of changes on a base form: the change's want is "" for a valid draft, else a substring of a message.
func check(t *testing.T, base func() Form, cases []struct {
	name   string
	change func(*Form)
	want   string
}) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base()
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

type tcase = struct {
	name   string
	change func(*Form)
	want   string
}

// TestDraft_Standalone_RWEB4: the standalone form makes a gateway.yml the core validator accepts, and refuses what the form can see.
func TestDraft_Standalone_RWEB4(t *testing.T) {
	check(t, standalone, []tcase{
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
		{"unknown topology", func(f *Form) { f.Topology = "ring" }, "topology"},
	})
}

// TestDraft_VIPHA_RWEB5: a static-VIP pair draft validates, and the form refuses the addresses that cannot pair.
func TestDraft_VIPHA_RWEB5(t *testing.T) {
	check(t, vipHA, []tcase{
		{"valid primary", func(f *Form) {}, ""},
		{"valid secondary", func(f *Form) {
			f.Role = "secondary"
			f.HAAddr = "192.168.255.2/30"
			f.HAPeer = "192.168.255.1"
			f.LANAddress = "10.10.0.2/24"
		}, ""},
		{"DHCP WAN refused", func(f *Form) { f.WANAddress = "dhcp"; f.WANGateway = "" }, "static WAN"},
		{"peer off the HA network", func(f *Form) { f.HAPeer = "192.168.9.2" }, "HA link's network"},
		{"peer is own address", func(f *Form) { f.HAPeer = "192.168.255.1" }, "HA link's network"},
		{"no role", func(f *Form) { f.Role = "" }, "role"},
		{"vrid 0", func(f *Form) { f.VRID = 0 }, "vrid"},
		{"shared WAN outside the WAN", func(f *Form) { f.VIPWAN = "198.51.100.3/29" }, "outside the WAN"},
		{"shared LAN outside the LAN", func(f *Form) { f.VIPLAN = "10.99.0.254/24" }, "outside the LAN"},
		{"HA link MAC equals WAN", func(f *Form) { f.HAMAC = f.WANMAC }, "HA link has the MAC"},
	})
}

// TestDraft_SharedHA_RWEB6: a shared-WAN pair draft needs DHCP on the WAN and the other node's LAN address.
func TestDraft_SharedHA_RWEB6(t *testing.T) {
	check(t, sharedHA, []tcase{
		{"valid primary", func(f *Form) {}, ""},
		{"with a witness", func(f *Form) { f.Witness = "10.20.0.5" }, ""},
		{"static WAN refused", func(f *Form) { f.WANAddress = "203.0.113.2/29"; f.WANGateway = "203.0.113.1" }, "dhcp"},
		{"peer LAN outside the LAN", func(f *Form) { f.PeerLAN = "10.30.0.3" }, "other node's LAN address is outside"},
		{"witness not an address", func(f *Form) { f.Witness = "witness" }, "witness"},
	})
}

// TestDraft_YAMLNamesTheSharedKeysOfThePair_RWEB5 checks that a pair's draft names the files `dmzctl bootstrap` makes, not secrets.
func TestDraft_YAMLNamesTheSharedKeysOfThePair_RWEB5(t *testing.T) {
	b, msgs, err := Draft(vipHA())
	if err != nil || len(msgs) != 0 {
		t.Fatalf("%v %v", err, msgs)
	}
	s := string(b)
	for _, want := range []string{AuthPassFile, SyncKeyFile, "vip:"} {
		if !strings.Contains(s, want) {
			t.Errorf("draft lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "password") || strings.Contains(s, "PASS") {
		t.Errorf("draft carries a secret-looking key:\n%s", s)
	}
}

// zoneOn is an extra zone on a NIC, with the given address.
func zoneOn(name, mac, addr string) Zone {
	return Zone{Name: name, MAC: mac, Address: addr, DHCP: true, DHCPFrom: "10.30.0.100", DHCPTo: "10.30.0.199", DNS: true}
}

// TestDraft_ExtraZones_RWEB13: more LAN zones on their own NICs draft to the list form of lan and validate; each zone is isolated by
// default (no internet) and the form refuses a NIC used twice, a name used twice and overlapping networks.
func TestDraft_ExtraZones_RWEB13(t *testing.T) {
	withZone := func(z Zone) func() Form {
		return func() Form {
			f := standalone()
			f.Zones = []Zone{z}
			return f
		}
	}
	base := withZone(zoneOn("guest", "aa:bb:cc:dd:ee:04", "10.30.0.1/24"))
	check(t, base, []tcase{
		{"valid guest zone", func(f *Form) {}, ""},
		{"zone on the WAN NIC", func(f *Form) { f.Zones[0].MAC = f.WANMAC }, "same NIC"},
		{"zone on the LAN NIC", func(f *Form) { f.Zones[0].MAC = f.LANMAC }, "same NIC"},
		{"zone with no NIC", func(f *Form) { f.Zones[0].MAC = "" }, "NIC is not chosen"},
		{"zone name is the LAN name", func(f *Form) { f.Zones[0].Name = f.LANName }, "used already"},
		{"zone overlaps the LAN", func(f *Form) {
			f.Zones[0].Address = "10.10.0.5/24"
			f.Zones[0].DHCPFrom, f.Zones[0].DHCPTo = "10.10.0.100", "10.10.0.199"
		}, "overlaps"},
		{"zone DHCP outside its network", func(f *Form) { f.Zones[0].DHCPTo = "10.99.0.9" }, "DHCP range"},
	})
	b, msgs, err := Draft(base())
	if err != nil || len(msgs) != 0 {
		t.Fatalf("%v %v", err, msgs)
	}
	if !strings.Contains(string(b), "to_wan: deny") {
		t.Errorf("an extra zone is not isolated from the internet by default:\n%s", b)
	}
	if !strings.Contains(string(b), "name: guest") {
		t.Errorf("the extra zone is not in the lan list:\n%s", b)
	}
}

// TestDraft_HALinkOnItsOwnNIC_RWEB13: the HA link's NIC is chosen like the others, and it may not be a zone's NIC.
func TestDraft_HALinkOnItsOwnNIC_RWEB13(t *testing.T) {
	check(t, vipHA, []tcase{
		{"HA link on its own NIC", func(f *Form) {}, ""},
		{"HA link on the LAN NIC", func(f *Form) { f.HAMAC = f.LANMAC }, "same NIC"},
	})
}
