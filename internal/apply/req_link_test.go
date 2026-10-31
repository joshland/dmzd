// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"path/filepath"
	"reflect"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func extrasOf(t *testing.T, example string) Extras {
	t.Helper()
	d, err := config.Load(filepath.Join("..", "..", "reference", "examples", example+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	return ExtrasFromModel(m)
}

// R-LINK-4. TestLink_RLINK4_ExpectedNICList: the expected-NIC list holds the matched WAN (underlay name with a shared WAN), the first LAN, the HA
// interface and the declared ethernet links, in that order; bonds, bridges and VLANs (and a LAN that rides a declared link) are not listed.
func TestLink_RLINK4_ExpectedNICList(t *testing.T) {
	tests := []struct {
		example string
		want    []Link
	}{
		{"gateway-standalone", []Link{{"wan0", "aa:bb:cc:dd:ee:01", ""}, {"lan0", "aa:bb:cc:dd:ee:02", ""}}},
		{"gateway-vlan", []Link{{"wan0", "aa:bb:cc:dd:ee:01", ""}, {"trunk0", "aa:bb:cc:dd:ee:02", ""}}},
		{"gateway-bond-bridge", []Link{{"wan0", "aa:bb:cc:dd:ee:01", ""}, {"eth-x", "aa:bb:cc:dd:ee:12", ""}}},
		{"gateway-ha-6in4", []Link{{"wan0", "aa:bb:cc:dd:ee:01", ""}, {"lan0", "aa:bb:cc:dd:ee:02", ""}, {"ha0", "aa:bb:cc:dd:ee:03", ""}}},
		{"gateway-ha-shared-wan", []Link{{"wan0p", "aa:bb:cc:dd:ee:01", ""}, {"lan0", "aa:bb:cc:dd:ee:02", ""}, {"ha0", "aa:bb:cc:dd:ee:03", ""}}},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			if got := extrasOf(t, tc.example).Links; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("links\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// R-LINK-10. TestLink_RLINK10_VirtualLinks: every declared non-ethernet link is listed with parent and id (VLAN only), then the 6in4 device.
func TestLink_RLINK10_VirtualLinks(t *testing.T) {
	tests := []struct {
		example string
		want    []VLink
	}{
		{"gateway-standalone", nil},
		{"gateway-vlan", []VLink{{Name: "v20", Kind: "vlan", Parent: "trunk0", ID: 20}, {Name: "v30", Kind: "vlan", Parent: "trunk0", ID: 30}}},
		{"gateway-bond-bridge", []VLink{{Name: "bond0", Kind: "bond"}, {Name: "br0", Kind: "bridge"}, {Name: "v20", Kind: "vlan", Parent: "br0", ID: 20}}},
		{"gateway-6in4", []VLink{{Name: "he-wan0", Kind: "sit", Local: "any", Remote: "216.66.22.2", TTL: 255}}},
		{"gateway-ha-6in4", []VLink{{Name: "he-wan0", Kind: "sit", Local: "203.0.113.3", Remote: "216.66.22.2", TTL: 255}}},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			got := extrasOf(t, tc.example).VirtualLinks
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("virtual links\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}
