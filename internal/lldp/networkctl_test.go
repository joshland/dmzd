// SPDX-License-Identifier: GPL-2.0-only

package lldp

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func loadNet(t *testing.T, name string) []Neighbour {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := ParseNetworkctl(b)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return ns
}

// R-LINK-11
func TestLLDP_RLINK11_ParseNetworkctl(t *testing.T) {
	tests := []struct {
		file string
		want []Neighbour
	}{
		{"networkctl-one.json", []Neighbour{
			{Iface: "lan0", Via: "LLDP", SysName: "sw-access.example.net", ChassisID: "00:aa:bb:cc:dd:ee", Descr: "Example OS 1.2 Linux x86_64",
				PortID: "02:00:00:00:00:09", PortDescr: "tap0", Caps: []string{"bridge"}},
		}},
		{"networkctl-two-links.json", []Neighbour{
			{Iface: "lan0", Via: "LLDP", SysName: "sw-a", ChassisID: "00:aa:bb:cc:dd:01", PortID: "1"},
			{Iface: "lan0", Via: "LLDP", ChassisID: "00:aa:bb:cc:dd:02", Descr: "no name or caps", PortID: "7"},
			{Iface: "wan0", Via: "LLDP", SysName: "sw-core", ChassisID: "00:11:22:33:44:55", Descr: "Example switch OS 1.2", PortID: "Gi1/0/3",
				PortDescr: "GigabitEthernet1/0/3", Caps: []string{"bridge", "router"}},
		}},
		{"networkctl-empty.json", nil},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			if got := loadNet(t, tc.file); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got\n%+v\nwant\n%+v", got, tc.want)
			}
		})
	}
	for _, in := range []string{"", "  \n"} {
		if ns, err := ParseNetworkctl([]byte(in)); err != nil || ns != nil {
			t.Errorf("%q: %v %v", in, ns, err)
		}
	}
	if _, err := ParseNetworkctl([]byte(`{"Neighbors":`)); err == nil {
		t.Error("broken json: want an error")
	}
	ns, err := ParseNetworkctl([]byte(`{"Neighbors":[{"InterfaceName":"e0","Neighbors":[{"ChassisID":"aa","PortID":"1","SystemName":"sw\u0007\u001b[31m"}]}]}`))
	if err != nil || len(ns) != 1 || strings.ContainsAny(ns[0].SysName, "\a\x1b") {
		t.Errorf("control characters kept: %+v %v", ns, err)
	}
}

// R-LINK-13
func TestLLDP_RLINK13_LinesNetworkctl(t *testing.T) {
	got := Lines(loadNet(t, "networkctl-two-links.json"), []string{"wan0", "lan1"})
	want := []string{
		"wan0     sw-core port Gi1/0/3 (GigabitEthernet1/0/3) caps bridge,router",
		"lan1     no neighbour",
		"lan0     sw-a port 1",
		"lan0     00:aa:bb:cc:dd:02 port 7",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}
