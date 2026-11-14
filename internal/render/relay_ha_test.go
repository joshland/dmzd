// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// R-DHCP-12, R-DNSN-2. TestRelay_RDHCP12_ClassifyRelayLease: the daemon's name rules, run on the rendered table, name a lease of a relay subnet under its zone's domain
// (the lease is not inside any zone network, which used to make it "its zone does not register lease names").
func TestRelay_RDHCP12_ClassifyRelayLease(t *testing.T) {
	_, p := relayCase(t)
	text, _ := fileText(p, relayLeased)
	tab, err := leasezones.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if fqdn, zone, why, ok := tab.Classify("laptop", "10.201.2.77"); !ok || fqdn != "laptop.office.example.net." || zone != "office" {
		t.Errorf("relay lease: %q %q %q %v", fqdn, zone, why, ok)
	}
	if _, _, _, ok := tab.Classify("laptop", "10.77.0.5"); ok {
		t.Error("an address in no zone and no relay subnet must not become a name")
	}
}

// R-DHCP-10, R-DHCP-11, R-DHCP-7. TestRelay_RDHCP10_HAPairRendersTheSame: in an HA pair both roles render the same relay subnets (same ids, pools, options) and the
// same routes back, so the Kea hot-standby hook sees the same subnets on both nodes and replicates their leases like the zone's.
func TestRelay_RDHCP10_HAPairRendersTheSame(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "ha-linklocal-fw", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const relay = "    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.20.0.9}\n      - {subnet: 10.200.2.0/24, range: 10.200.2.10 - 10.200.2.250, via: 10.20.0.9}\n"
	var subs [2]map[string]keaSub
	var routes [2]string
	for i, role := range []string{"primary", "secondary"} {
		text := strings.Replace(string(b), "role: primary", "role: "+role, 1)
		text = strings.Replace(text, "    range: 10.20.0.100 - 10.20.0.199\n", "    range: 10.20.0.100 - 10.20.0.199\n"+relay, 1)
		doc, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if errs := validate.Validate(doc); len(errs) != 0 {
			t.Fatalf("%s: %v", role, errs)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		p := Render(m)
		subs[i] = keaSubnets(t, p)
		if k, _ := fileText(p, relayKea); !strings.Contains(k, "libdhcp_ha.so") {
			t.Errorf("%s: no HA hook in Kea's config", role)
		}
		for _, r := range m.Routes {
			routes[i] += r.To.String() + ">" + r.Via.String() + " "
		}
	}
	if len(subs[0]) != 3 || len(subs[1]) != 3 {
		t.Fatalf("want the zone and two relay subnets on each node: %v / %v", subs[0], subs[1])
	}
	for sn, a := range subs[0] {
		o := subs[1][sn]
		if a.ID != o.ID || a.Pools[0].Pool != o.Pools[0].Pool || a.option("routers") != o.option("routers") {
			t.Errorf("%s differs between the nodes: %+v / %+v", sn, a, o)
		}
	}
	if routes[0] != routes[1] || routes[0] != "10.200.1.0/24>10.20.0.9 10.200.2.0/24>10.20.0.9 " {
		t.Errorf("routes: %q / %q", routes[0], routes[1])
	}
}
