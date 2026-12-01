// SPDX-License-Identifier: GPL-2.0-only

package lldp

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func load(t *testing.T, name string) []Neighbour {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return ns
}

// R-LINK-11
func TestLLDP_RLINK11_Parse(t *testing.T) {
	tests := []struct {
		file string
		want []Neighbour
	}{
		{"two-interfaces.json", []Neighbour{
			{Iface: "lan0", Via: "LLDP", Age: "1 day, 02:00:00", SysName: "sw-access", ChassisType: "mac", ChassisID: "00:aa:bb:cc:dd:ee", Descr: "Example access switch",
				PortType: "local", PortID: "17", PortDescr: "port 17", MgmtIPs: []string{"192.0.2.3"},
				VLANs: []VLAN{{20, true, ""}, {30, false, "voice"}}},
			{Iface: "wan0", Via: "LLDP", Age: "0 day, 00:05:03", SysName: "sw-core", ChassisType: "mac", ChassisID: "00:11:22:33:44:55", Descr: "Example switch OS 1.2",
				PortType: "ifname", PortID: "Gi1/0/3", PortDescr: "GigabitEthernet1/0/3", MgmtIPs: []string{"192.0.2.2", "2001:db8::2"},
				VLANs: []VLAN{{10, true, ""}}},
		}},
		{"single-object.json", []Neighbour{
			{Iface: "eth1", Via: "LLDP", Age: "0 day, 00:00:09", ChassisType: "mac", ChassisID: "02:00:00:00:00:01", Descr: "No system name here",
				PortType: "mac", PortID: "02:00:00:00:00:09"},
		}},
		{"two-neighbours.json", []Neighbour{
			{Iface: "lan0", Via: "LLDP", Age: "0 day, 00:01:00", SysName: "sw-a", ChassisType: "mac", ChassisID: "00:00:5e:00:53:01", PortType: "ifname", PortID: "1/1",
				PortDescr: "uplink", MgmtIPs: []string{"192.0.2.10"}},
			{Iface: "lan0", Via: "LLDP", Age: "0 day, 00:01:30", SysName: "phone", ChassisType: "mac", ChassisID: "00:00:5e:00:53:02", PortType: "mac", PortID: "00:00:5e:00:53:02"},
		}},
		{"empty.json", nil},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			got := load(t, tc.file)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got\n%+v\nwant\n%+v", got, tc.want)
			}
		})
	}
}

// R-LINK-11
func TestLLDP_RLINK11_ParseErrorsAndCleaning(t *testing.T) {
	if _, err := Parse([]byte(`{"lldp":`)); err == nil {
		t.Error("broken json: want an error")
	}
	long := strings.Repeat("x", 200)
	in := `{"lldp":{"interface":{"eth0":{"chassis":{"sw\u0007\u001b[31m":{"id":{"type":"mac","value":"aa"},"descr":"` + long + `"}},"port":{"id":{"type":"local","value":"1"}}}}}}`
	ns, err := Parse([]byte(in))
	if err != nil || len(ns) != 1 {
		t.Fatalf("%v %v", ns, err)
	}
	if strings.ContainsAny(ns[0].SysName, "\a\x1b") {
		t.Errorf("control characters kept: %q", ns[0].SysName)
	}
	if len(ns[0].Descr) > maxText+3 {
		t.Errorf("description not bounded: %d", len(ns[0].Descr))
	}
}

// R-LINK-12
func TestLLDP_RLINK12_Diff(t *testing.T) {
	base := load(t, "two-interfaces.json") // lan0, wan0
	edit := func(f func(ns []Neighbour)) []Neighbour {
		c := make([]Neighbour, len(base))
		copy(c, base)
		f(c)
		return c
	}
	tests := []struct {
		name  string
		after []Neighbour
		want  []Change
	}{
		{"same", base, nil},
		{"gone", base[:1],
			[]Change{{Iface: "wan0", Kind: Gone, Before: "Gi1/0/3", Name: "sw-core"}}},
		{"added", append(append([]Neighbour(nil), base...), Neighbour{Iface: "eth9", ChassisID: "ff", PortID: "p1"}),
			[]Change{{Iface: "eth9", Kind: Added, After: "p1", Name: "ff"}}},
		{"port changed", edit(func(n []Neighbour) { n[1].PortID = "Gi1/0/4" }),
			[]Change{{Iface: "wan0", Kind: PortChanged, Before: "Gi1/0/3", After: "Gi1/0/4", Name: "sw-core"}}},
		{"vlan changed", edit(func(n []Neighbour) { n[1].VLANs = []VLAN{{11, true, ""}} }),
			[]Change{{Iface: "wan0", Kind: VLANsChanged, Before: "10*", After: "11*", Name: "sw-core"}}},
		{"cable to another switch", edit(func(n []Neighbour) { n[1].ChassisID = "00:00:00:00:00:99"; n[1].SysName = "sw-b" }),
			[]Change{{Iface: "wan0", Kind: Added, After: "Gi1/0/3", Name: "sw-b"}, {Iface: "wan0", Kind: Gone, Before: "Gi1/0/3", Name: "sw-core"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Diff(base, tc.after); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// R-LINK-13
func TestLLDP_RLINK13_Lines(t *testing.T) {
	tests := []struct {
		name  string
		file  string
		links []string
		want  []string
	}{
		{"named links first, none shown", "two-interfaces.json", []string{"wan0", "lan1"}, []string{
			"wan0     sw-core port Gi1/0/3 (GigabitEthernet1/0/3) vlan 10* mgmt 192.0.2.2,2001:db8::2 age 0 day, 00:05:03",
			"lan1     no neighbour",
			"lan0     sw-access port 17 (port 17) vlan 20*,30 mgmt 192.0.2.3 age 1 day, 02:00:00",
		}},
		{"chassis id when no name", "single-object.json", nil, []string{
			"eth1     02:00:00:00:00:01 port 02:00:00:00:00:09 age 0 day, 00:00:09",
		}},
		{"empty", "empty.json", []string{"wan0"}, []string{"wan0     no neighbour"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Lines(load(t, tc.file), tc.links); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}
