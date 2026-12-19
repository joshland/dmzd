// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"os"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestExtras_RMWAN3_UplinkNICIsNamed: an uplink's NIC is in the apply's link list after the LAN zones, so it is renamed like the others and never
// gets the unused-NIC file of R-NET-13.
func TestExtras_RMWAN3_UplinkNICIsNamed(t *testing.T) {
	validate.UplinksBuilt = true
	t.Cleanup(func() { validate.UplinksBuilt = false })
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(append(b, "schema_version: 2\nuplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:03'}, address: dhcp}\n"...))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	x := ExtrasFromModel(m)
	if len(x.Links) != 3 || x.Links[2].Name != "wan1" || x.Links[2].Mac != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("links %+v", x.Links)
	}
	unused, _, _, err := ClassifyNICs(`[{"ifname":"enp9s0","link_type":"ether","address":"aa:bb:cc:dd:ee:03","addr_info":[]}]`, x, nil)
	if err != nil || len(unused) != 0 {
		t.Errorf("the uplink's NIC is unused: %v %v", unused, err)
	}
}
