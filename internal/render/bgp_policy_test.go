// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// policyFile renders the routing file of the standalone example whose lan0 carries the remote_networks text (indented under lan, "" for none), with the routing section
// after it. The document must validate.
func policyFile(t *testing.T, remote, routing string) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if remote != "" {
		s = strings.Replace(s, "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  remote_networks: "+remote+"\n", 1)
	}
	return policyRender(t, s+"\nschema_version: 2\n"+routing)
}

func policyRender(t *testing.T, doc string) string {
	t.Helper()
	d, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(d); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	f := Render(m).File(birdRouting)
	if f == nil {
		t.Fatal("no routing file")
	}
	return f.Content
}

func policyRouting(sets string, neighbors ...string) string {
	return "routing:\n  router_id: 10.10.0.1\n" + sets + "  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - " + strings.Join(neighbors, "\n      - ") + "\n"
}

// R-RTG-16: accept: renders after the guards, before the named import filter's verdict; a prefix set is expanded; accept: none imports nothing; allow_default keeps the
// default route out of the accept set; no accept and no bound stays permissive (Q-RTG-7); bird parses the file.
func TestBGPPolicy_RRTG16_AcceptRenders(t *testing.T) {
	f := policyFile(t, "", policyRouting("  prefix_sets:\n    branch-lans: [10.20.0.0/16, 10.21.0.0/16]\n",
		"{name: core0, address: 10.10.0.2, asn: 64513, accept: [branch-lans, 10.30.0.0/16]}",
		"{name: open, address: 10.10.0.3, asn: 64514}",
		"{name: nothing, address: 10.10.0.4, asn: 64515, accept: none}",
		"{name: dflt, address: 10.10.0.5, asn: 64516, accept: [10.20.0.0/16], allow_default: true}"))
	rqOrder(t, "core0", guardProto(t, f, "core0"),
		"if net ~ DMZ_RTG_OWN then reject;",
		"if ! (net ~ [ 10.20.0.0/16+, 10.21.0.0/16+, 10.30.0.0/16+ ]) then reject;",
		"        accept;",
		"import limit 1000 action restart;")
	if open := guardProto(t, f, "open"); strings.Contains(open, "! (net ~") {
		t.Errorf("a neighbor with no accept and no bound stays permissive:\n%s", open)
	}
	if none := guardProto(t, f, "nothing"); !strings.Contains(none, "    reject;") || strings.Contains(none, "        accept;") {
		t.Errorf("accept: none imports nothing:\n%s", none)
	}
	if d := guardProto(t, f, "dflt"); !strings.Contains(d, "if ! (net ~ [ 10.20.0.0/16+ ]) && net != 0.0.0.0/0 then reject;") {
		t.Errorf("allow_default keeps the default route out of the accept set:\n%s", d)
	}
	birdParse(t, "dmz-routing.conf", f)
}

// R-RTG-15: the zone's remote_networks (mapping or list form) is the neighbor's default accept; its deny is refused first (deny beats allow at any prefix length); the
// neighbor's accept narrows the bound; every other zone's remote networks are refused.
func TestBGPPolicy_RRTG15_ZoneBoundDenyAndOtherZones(t *testing.T) {
	nb := "{name: core0, address: 10.10.0.2, asn: 64513%s}"
	for _, tc := range []struct {
		name, remote, accept string
		want                 []string
		absent               string
	}{
		{"mapping: allow, deny first", "{allow: [10.20.0.0/14], deny: [10.23.0.0/16], learn: bgp}", "",
			[]string{"if net ~ [ 10.23.0.0/16+ ] then reject;", "if ! (net ~ [ 10.20.0.0/14+ ]) then reject;"}, ""},
		{"accept narrows the bound", "{allow: [10.20.0.0/14], deny: [10.23.0.0/16]}", ", accept: [10.21.0.0/16]",
			[]string{"if net ~ [ 10.23.0.0/16+ ] then reject;", "if ! (net ~ [ 10.21.0.0/16+ ]) then reject;"}, "10.20.0.0/14+"},
		{"Q-RTG-8 private space is narrowed to the zone (field unit, 2.1.87)", "[10.12.1.0/24, 10.50.1.0/24]", ", accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]",
			[]string{"if ! (net ~ [ 10.12.1.0/24+, 10.50.1.0/24+ ]) then reject;"}, "10.0.0.0/8"},
		{"list form is a bound with no deny", "[10.40.0.0/16, 10.50.1.0/24]", "",
			[]string{"if ! (net ~ [ 10.40.0.0/16+, 10.50.1.0/24+ ]) then reject;"}, "then reject;\n    if net ~ [ 10.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := policyFile(t, tc.remote, policyRouting("", strings.Replace(nb, "%s", tc.accept, 1)))
			p := guardProto(t, f, "core0")
			rqOrder(t, "core0", p, append([]string{"if net ~ DMZ_RTG_OWN then reject;"}, tc.want...)...)
			if tc.absent != "" && strings.Contains(p, tc.absent) {
				t.Errorf("%q must not be rendered:\n%s", tc.absent, p)
			}
			birdParse(t, "dmz-routing.conf", f)
		})
	}
	t.Run("another zone's remote networks are denied", func(t *testing.T) {
		doc := `schema_version: 2
hostname: fw-two
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, name: wan0, mode: gateway, address: 203.0.113.2/29, gateway: 203.0.113.1, dns: [9.9.9.9]}
lan:
  - {match: {mac: "aa:bb:cc:dd:ee:02"}, name: lan0, mode: flat, address: 10.10.0.1/24, remote_networks: {allow: [10.20.0.0/16]}, dhcp: {enabled: false}}
  - {match: {mac: "aa:bb:cc:dd:ee:03"}, name: lan1, mode: flat, address: 10.11.0.1/24, remote_networks: [10.40.0.0/16], dhcp: {enabled: false}}
` + policyRouting("", "{name: core0, address: 10.10.0.2, asn: 64513}")
		f := policyRender(t, doc)
		rqOrder(t, "core0", guardProto(t, f, "core0"),
			"if net ~ [ 10.40.0.0/16+ ] then reject;", // zone lan1's remote network, believed on lan1 only
			"if ! (net ~ [ 10.20.0.0/16+ ]) then reject;")
		birdParse(t, "dmz-routing.conf", f)
	})
}

// R-RTG-16: announce: renders the named sources and networks; a network is announced from any source but BGP unless `learned` is declared (R-RTG-14 still refuses every
// other re-export); redistribute is the alias; none announces nothing; any is connected, static and learned.
func TestBGPPolicy_RRTG16_AnnounceRenders(t *testing.T) {
	f := policyFile(t, "", policyRouting("  prefix_sets:\n    mine: [10.77.0.0/16]\n",
		"{name: a, address: 10.10.0.2, asn: 64513, announce: [connected, static]}",
		"{name: b, address: 10.10.0.3, asn: 64514, announce: [mine, 10.78.0.0/16]}",
		"{name: c, address: 10.10.0.4, asn: 64515, announce: learned}",
		"{name: d, address: 10.10.0.5, asn: 64516, announce: none}",
		"{name: e, address: 10.10.0.6, asn: 64517, redistribute: [connected]}",
		"{name: f, address: 10.10.0.7, asn: 64518, announce: any}"))
	for name, want := range map[string]string{
		"a": "if source ~ [ RTS_DEVICE, RTS_STATIC ] then accept;",
		"b": "if source != RTS_BGP && net ~ [ 10.77.0.0/16+, 10.78.0.0/16+ ] then accept;",
		"c": "if source ~ [ RTS_BGP ] then accept;",
		"e": "if source ~ [ RTS_DEVICE ] then accept;",
		"f": "if source ~ [ RTS_DEVICE, RTS_STATIC, RTS_BGP ] then accept;",
	} {
		rqOrder(t, "neighbor "+name, guardProto(t, f, name), "export filter {", want)
	}
	if p := guardProto(t, f, "d"); !strings.Contains(p, "export filter {\n            reject;") {
		t.Errorf("announce: none exports nothing:\n%s", p)
	}
	for _, name := range []string{"a", "b", "d", "e"} { // no declaration of `learned`: no BGP route leaves
		if p := guardProto(t, f, name); strings.Contains(p, "RTS_BGP") && name != "b" {
			t.Errorf("neighbor %s re-exports without declaring learned:\n%s", name, p)
		}
	}
	birdParse(t, "dmz-routing.conf", f)
}
