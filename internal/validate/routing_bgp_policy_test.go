// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// policyDoc is the standalone example (LAN 10.10.0.0/24) with lan0's remote_networks replaced by bound ("" for none) and one BGP neighbor core0 on lan0 with the given extra keys.
func policyDoc(t *testing.T, bound, neighbor, sets string) string {
	t.Helper()
	base := routesBase(t)
	if bound != "" {
		base = strings.Replace(base, "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  remote_networks:"+bound+"\n", 1)
	}
	return base + "\nschema_version: 2\nrouting:\n" + sets + "  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: core0, address: 10.10.0.2, asn: 64513" + neighbor + "}\n"
}

const policyBound = "\n    allow: [10.20.0.0/14]\n    deny: [10.23.0.0/16]\n    learn: bgp"

// R-RTG-15, R-RTG-16: remote_networks takes {allow, deny, learn}, the list form stays, and a neighbor's accept: stays outside deny; an entry wider than allow is narrowed
// to it (Q-RTG-8), and only one that overlaps no allow network is refused; errors name both.
func TestRouting_RRTG15_RRTG16_AcceptValidation(t *testing.T) {
	sets := "  prefix_sets:\n    branch-lans: [10.20.0.0/16, 10.21.0.0/16]\n    wide: [10.20.0.0/16, 10.99.0.0/16]\n"
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"mapping form with deny and learn", policyDoc(t, policyBound, "", ""), ""},
		{"list form stays", policyDoc(t, "\n    - 10.20.0.0/16", "", ""), ""},
		{"accept inside allow", policyDoc(t, policyBound, ", accept: [10.20.0.0/16, 10.21.5.0/24]", ""), ""},
		{"accept a set", policyDoc(t, policyBound, ", accept: [branch-lans]", sets), ""},
		{"accept any alone", policyDoc(t, policyBound, ", accept: any", ""), ""},
		{"accept none alone", policyDoc(t, policyBound, ", accept: none", ""), ""},
		{"accept without a bound is not checked", policyDoc(t, "", ", accept: [172.16.0.0/12]", ""), ""},
		{"accept with no overlap at all names both", policyDoc(t, policyBound, ", accept: [10.30.0.0/16]", ""), "routing.bgp.neighbors[0].accept: no entry overlaps the remote_networks allow set of zone lan0 (10.20.0.0/14)"},
		{"Q-RTG-8 private space over a narrower zone is valid (field unit, 2.1.87)", policyDoc(t, policyBound, ", accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]", ""), ""},
		{"Q-RTG-8 an entry inside allow beside wider ones", policyDoc(t, policyBound, ", accept: [10.20.0.0/16, 192.168.0.0/16]", ""), ""},
		{"accept inside deny names both", policyDoc(t, policyBound, ", accept: [10.23.4.0/24]", ""), "accept[0]: 10.23.4.0/24 is inside 10.23.0.0/16, which zone lan0 denies"},
		{"Q-RTG-8 a set with one entry outside allow", policyDoc(t, policyBound, ", accept: [wide]", sets), ""},
		{"accept names an unknown word", policyDoc(t, policyBound, ", accept: [nowhere]", ""), `accept[0]: "nowhere" is neither a prefix`},
		{"accept connected is for announce", policyDoc(t, "", ", accept: [connected]", ""), "connected is for announce"},
		{"any is alone", policyDoc(t, "", ", accept: [any, 10.20.0.0/16]", ""), "any is given alone"},
		{"unknown remote_networks key", policyDoc(t, "\n    allow: [10.20.0.0/16]\n    permit: [1]", "", ""), "remote_networks.permit: unknown key"},
		{"allow is required", policyDoc(t, "\n    deny: [10.20.0.0/16]", "", ""), "remote_networks.allow: required"},
		{"deny must be a network", policyDoc(t, "\n    allow: [10.20.0.0/16]\n    deny: [nope]", "", ""), "remote_networks.deny[0]"},
		{"learn is bgp", policyDoc(t, "\n    allow: [10.20.0.0/16]\n    learn: ospf", "", ""), "remote_networks.learn: must be bgp"},
		{"allow keeps the overlap checks", policyDoc(t, "\n    allow: [10.10.0.0/25]", "", ""), "overlaps the LAN zone lan0"}, // Q-RTG-9: inside the zone; an envelope over it is valid
		{"prefix set name is not a keyword", policyDoc(t, "", "", "  prefix_sets:\n    any: [10.20.0.0/16]\n"), "routing.prefix_sets.any: the name is a keyword"},
		{"prefix set needs networks", policyDoc(t, "", "", "  prefix_sets:\n    empty: []\n"), "routing.prefix_sets.empty: must be a non-empty list"},
		{"prefix set entries are networks", policyDoc(t, "", "", "  prefix_sets:\n    bad: [nope]\n"), "routing.prefix_sets.bad[0]"},
		{"announce forms", policyDoc(t, "", ", announce: [connected, static, branch-lans, 10.30.0.0/16, learned]", sets), ""},
		{"announce none", policyDoc(t, "", ", announce: none", ""), ""},
		{"announce unknown word", policyDoc(t, "", ", announce: [everything]", ""), "announce[0]"},
		{"announce and redistribute", policyDoc(t, "", ", announce: [connected], redistribute: [connected]", ""), "announce: is not given together with redistribute"},
		{"announce and export", policyDoc(t, "", ", announce: [connected], export: f", "  filters:\n    - {name: f, rules: [{source: device, action: accept}]}\n"), "announce: is not given together with export"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// R-RTG-15: learn: bgp with no BGP to learn from is an error.
func TestRouting_RRTG15_LearnNeedsBGP(t *testing.T) {
	base := strings.Replace(routesBase(t), "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  remote_networks:\n    allow: [10.20.0.0/16]\n    learn: bgp\n", 1) + "\nschema_version: 2\n"
	doc, err := config.Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "remote_networks.learn: bgp needs routing.bgp.enabled") {
		t.Errorf("got %q", got)
	}
}
