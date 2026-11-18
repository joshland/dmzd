// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"testing"
)

// R-WEB-35: the overview lists every interface with its static address, the virtual addresses and the resolver, for the import page.
func TestOverview_RWEB35_ListsInterfacesAddressesAndVIPs(t *testing.T) {
	data, err := os.ReadFile("testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Convert(data, Options{Source: "pair.xml"})
	if err != nil {
		t.Fatal(err)
	}
	o := res.Overview
	if len(o.Interfaces) < 2 {
		t.Fatalf("interfaces = %+v", o.Interfaces)
	}
	var wan, lan *OvInterface
	for i := range o.Interfaces {
		switch o.Interfaces[i].Role {
		case "wan":
			wan = &o.Interfaces[i]
		case "lan":
			if lan == nil {
				lan = &o.Interfaces[i]
			}
		}
	}
	if wan == nil || wan.V4 == "" || lan == nil || lan.V4 == "" || lan.Dev == "" {
		t.Errorf("wan %+v lan %+v: each should carry its device and static address", wan, lan)
	}
	if len(o.VIPs) == 0 || !o.HA {
		t.Errorf("a CARP pair export shows its virtual addresses: %+v ha=%v", o.VIPs, o.HA)
	}
	t.Logf("%+v", o)
}
