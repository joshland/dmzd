// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// hazPlan renders the HA-with-two-zones case (zones lan0 10.10.0.0/24 and lan5 10.11.0.0/24) with ha.vip.zones as given (a YAML block under ha.vip.zones) and
// the given extra top-level lines, as a schema 2 document.
func hazPlan(t *testing.T, zones, tail string) *plan.Plan {
	t.Helper()
	b, err := os.ReadFile("../../reference/golden_errors/multi-ha.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	s = strings.Replace(s, "  vip: {lan: 10.10.0.254/24, wan: 203.0.113.10/24}\n", "  vip:\n    lan: 10.10.0.254/24\n    wan: 203.0.113.10/24\n    zones:\n"+zones, 1)
	s = "schema_version: 2\n" + strings.Replace(s, "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n", "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n", 1) + tail
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

// R-HA-19 (Q-HA-30): every zone's VIPs are in the one VRRP instance, each on its zone's own interface; keepalived tracks every zone's interface.
func TestHAZones_RHA19_KeepalivedCarriesEveryZonesVIPs(t *testing.T) {
	p := hazPlan(t, "      lan5: [10.11.0.254/24, 10.11.0.253/24]\n", "")
	f := p.File("/etc/keepalived/keepalived.conf")
	if f == nil {
		t.Fatal("no keepalived.conf")
	}
	conf := f.Content
	if n := strings.Count(conf, "vrrp_instance "); n != 1 {
		t.Errorf("%d VRRP instances, want one (every VIP moves together):\n%s", n, conf)
	}
	for _, want := range []string{
		"        10.10.0.254/24 dev lan0\n",
		"        203.0.113.10/24 dev wan0\n",
		"        10.11.0.254/24 dev lan5\n",
		"        10.11.0.253/24 dev lan5\n",
		"    track_interface {\n        lan0\n        wan0\n        lan5\n    }",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("keepalived.conf lacks %q:\n%s", want, conf)
		}
	}
}

// R-HA-19, R-CFG-36 (Q-HA-30): the address a zone after the first hands its clients as router and DNS server is its first VIP, not the node's own address;
// the first zone keeps ha.vip.lan.
func TestHAZones_RHA19_ClientsOfAZoneGetItsVIP(t *testing.T) {
	p := hazPlan(t, "      lan5: [10.11.0.254/24, 10.11.0.253/24]\n", "")
	kea := p.File("/etc/kea/kea-dhcp4.conf")
	if kea == nil {
		t.Fatal("no kea-dhcp4.conf")
	}
	i := strings.Index(kea.Content, `"subnet": "10.11.0.0/24"`)
	if i < 0 {
		t.Fatalf("no subnet for the second zone:\n%s", kea.Content)
	}
	zone := kea.Content[i:]
	for _, bad := range []string{`"data": "10.11.0.1"`} {
		if strings.Contains(zone, bad) {
			t.Errorf("the second zone hands out the node's own address (%s) instead of its VIP:\n%s", bad, zone)
		}
	}
	if n := strings.Count(zone, `"data": "10.11.0.254"`); n < 2 {
		t.Errorf("the second zone's router and DNS server should be its first VIP 10.11.0.254, found it %d times:\n%s", n, zone)
	}
	first := kea.Content[:i]
	if !strings.Contains(first, `"data": "10.10.0.254"`) {
		t.Errorf("the first zone lost ha.vip.lan:\n%s", first)
	}
}

// R-HA-19, R-RTG-8 (Q-HA-30): under HA the next hop a BGP neighbor is given is the VIP of the neighbor's own zone: a peer in the second zone cannot reach the
// first zone's VIP, so each neighbor's export names the VIP of the zone its address is in.
func TestHAZones_RHA19_BGPNextHopIsTheNeighborsZoneVIP(t *testing.T) {
	tail := `routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.9, asn: 64513, source: lan0, redistribute: [connected]}
      - {name: dmz1, address: 10.11.0.9, asn: 64514, source: lan5, redistribute: [connected]}
`
	p := hazPlan(t, "      lan5: [10.11.0.254/24]\n", tail)
	f := p.File("/etc/bird/dmz-routing.conf")
	if f == nil {
		t.Fatal("no dmz-routing.conf")
	}
	section := func(proto string) string {
		i := strings.Index(f.Content, "protocol bgp "+proto+" {")
		if i < 0 {
			t.Fatalf("no protocol %s:\n%s", proto, f.Content)
		}
		rest := f.Content[i:]
		if j := strings.Index(rest, "\n}\n"); j > 0 {
			return rest[:j]
		}
		return rest
	}
	if s := section("dmzbgp_core0"); !strings.Contains(s, "bgp_next_hop = 10.10.0.254;") || strings.Contains(s, "10.11.0.254") {
		t.Errorf("the first zone's neighbor should get 10.10.0.254:\n%s", s)
	}
	if s := section("dmzbgp_dmz1"); !strings.Contains(s, "bgp_next_hop = 10.11.0.254;") || strings.Contains(s, "10.10.0.254") {
		t.Errorf("the second zone's neighbor should get 10.11.0.254:\n%s", s)
	}
}

// R-HA-19 (Q-HA-30): conntrackd ignores the traffic to the node's own and shared addresses in every zone, as it does in the first (that traffic is not
// forwarded and must not be synchronised).
func TestHAZones_RHA19_ConntrackdIgnoresEveryZonesLocalAddresses(t *testing.T) {
	p := hazPlan(t, "      lan5: [10.11.0.254/24, 10.11.0.253/24]\n", "")
	f := p.File("/etc/conntrackd/conntrackd.conf")
	if f == nil {
		t.Fatal("no conntrackd.conf")
	}
	for _, a := range []string{"10.10.0.1", "10.10.0.254", "10.11.0.1", "10.11.0.254", "10.11.0.253"} {
		if !strings.Contains(f.Content, a) {
			t.Errorf("conntrackd.conf does not ignore %s", a)
		}
	}
}
