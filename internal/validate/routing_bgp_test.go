// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// routingBGP is a valid BGP section on the standalone example: one neighbor on the LAN with filters; the cases replace one part of it.
const routingBGP = `routing:
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - name: core0
        address: 10.10.0.2
        asn: 64513
        source: lan0
        next_hop_self: true
        default_originate: true
        import: bgp-in
        export: bgp-out
  filters:
    - name: bgp-in
      rules:
        - {match: 10.200.0.0/16, ge: 24, le: 24, action: accept}
        - {match: 0.0.0.0/0, ge: 0, le: 0, set: {local_pref: 200}, action: accept}
    - name: bgp-out
      rules:
        - {source: device, action: accept}
        - {source: static, set: {med: 50}, action: accept}
`

// R-RTG-5, R-RTG-6: the validation of routing.bgp and of the filter extensions, one rule per case.
func TestRouting_RRTG5_Validation(t *testing.T) {
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"valid BGP with filters", routingBase(t, routingBGP), ""},
		{"valid redistribute instead of export", routingBase(t, strings.Replace(routingBGP, "        export: bgp-out\n", "        redistribute: [connected, static]\n", 1)), ""},
		{"valid multihop and an address source", routingBase(t, strings.Replace(routingBGP, "source: lan0", "source: 10.10.0.1\n        multihop: 2", 1)), ""},
		{"disabled needs nothing", routingBase(t, "routing:\n  bgp: {enabled: false}\n"), ""},
		{"unknown bgp key", routingBase(t, strings.Replace(routingBGP, "    asn: 64512", "    asn: 64512\n    colour: red", 1)), "routing.bgp.colour: unknown key"},
		{"asn required", routingBase(t, strings.Replace(routingBGP, "    asn: 64512\n", "", 1)), "routing.bgp.asn: required"},
		{"asn range", routingBase(t, strings.Replace(routingBGP, "asn: 64512", "asn: 0", 1)), "routing.bgp.asn: must be an integer from 1 to 4294967295"},
		{"a neighbor is needed", routingBase(t, "routing:\n  bgp: {enabled: true, asn: 64512, neighbors: []}\n"), "routing.bgp.neighbors: required when bgp is enabled"},
		{"neighbor address required", routingBase(t, strings.Replace(routingBGP, "        address: 10.10.0.2\n", "", 1)), "routing.bgp.neighbors[0].address: required"},
		{"neighbor address is IPv4", routingBase(t, strings.Replace(routingBGP, "10.10.0.2", "2001:db8::2", 1)), "routing.bgp.neighbors[0].address: required: the neighbor's IPv4 address"},
		{"neighbor asn required", routingBase(t, strings.Replace(routingBGP, "        asn: 64513\n", "", 1)), "routing.bgp.neighbors[0].asn: required"},
		{"neighbor name chars", routingBase(t, strings.Replace(routingBGP, "name: core0", "name: a b", 1)), "routing.bgp.neighbors[0].name: required: letters"},
		{"multihop range", routingBase(t, strings.Replace(routingBGP, "next_hop_self: true", "multihop: 300", 1)), "routing.bgp.neighbors[0].multihop: must be an integer from 1 to 255"},
		{"source must be known", routingBase(t, strings.Replace(routingBGP, "source: lan0", "source: lan9", 1)), "routing.bgp.neighbors[0].source: must be an IPv4 address of this node or the name of a LAN zone"},
		{"export filter exists", routingBase(t, strings.Replace(routingBGP, "export: bgp-out", "export: nope", 1)), "routing.bgp.neighbors[0].export: no filter named nope"},
		{"import filter exists", routingBase(t, strings.Replace(routingBGP, "import: bgp-in", "import: nope", 1)), "routing.bgp.neighbors[0].import: no filter named nope"},
		{"redistribute and export are exclusive", routingBase(t, strings.Replace(routingBGP, "        export: bgp-out\n", "        export: bgp-out\n        redistribute: [connected]\n", 1)), "redistribute: is not given together with export"},
		{"redistribute values", routingBase(t, strings.Replace(routingBGP, "        export: bgp-out\n", "        redistribute: [kernel]\n", 1)), "routing.bgp.neighbors[0].redistribute[0]: must be connected or static"},
		{"no inline password", routingBase(t, strings.Replace(routingBGP, "        asn: 64513\n", "        asn: 64513\n        password: s3cret\n", 1)), "routing.bgp.neighbors[0].password: unknown key"},
		{"duplicate neighbor name", routingBase(t, strings.Replace(routingBGP, "    neighbors:\n", "    neighbors:\n      - {name: core0, address: 10.10.0.3, asn: 64514}\n", 1)), "duplicate neighbor name core0"},
		{"duplicate neighbor address", routingBase(t, strings.Replace(routingBGP, "    neighbors:\n", "    neighbors:\n      - {name: other, address: 10.10.0.2, asn: 64514}\n", 1)), "another neighbor has this address"},
		{"an IPv6 prefix in a BGP filter", routingBase(t, strings.Replace(routingBGP, "match: 10.200.0.0/16, ge: 24, le: 24", "match: 2001:db8::/32", 1)), "is not an IPv4 prefix: BGP neighbors are IPv4"},
		{"BGP with HA is refused until the pair preference is built", strings.Replace(routingBase(t, routingBGP), "schema_version: 2", "schema_version: 2\nha: {enabled: true}", 1), "routing.bgp: is refused with ha.enabled"},
		{"ge needs match", routingBase(t, strings.Replace(routingBGP, "{source: device, action: accept}", "{ge: 24, action: accept}", 1)), "rules[0].ge: needs match"},
		{"ge above le", routingBase(t, strings.Replace(routingBGP, "ge: 24, le: 24", "ge: 28, le: 24", 1)), "rules[0].ge: must not be above le"},
		{"ge below the prefix length", routingBase(t, strings.Replace(routingBGP, "match: 10.200.0.0/16, ge: 24", "match: 10.200.0.0/16, ge: 8", 1)), "rules[0].ge: must not be below the prefix length 16"},
		{"ge is a prefix length", routingBase(t, strings.Replace(routingBGP, "ge: 24, le: 24", "ge: 24, le: 40", 1)), "rules[0].le: must be a prefix length from 0 to 32"},
		{"or_longer and a range", routingBase(t, strings.Replace(routingBGP, "ge: 24, le: 24", "or_longer: true, ge: 24", 1)), "or_longer: is not used together with ge or le"},
		{"local_pref range", routingBase(t, strings.Replace(routingBGP, "local_pref: 200", "local_pref: -1", 1)), "set.local_pref: must be an integer from 0 to 4294967295"},
		{"next_hop must be an address or vip", routingBase(t, strings.Replace(routingBGP, "med: 50", "next_hop: lan", 1)), "set.next_hop: must be an IPv4 address or vip"},
		{"next_hop vip needs HA", routingBase(t, strings.Replace(routingBGP, "med: 50", "next_hop: vip", 1)), "set.next_hop: vip needs ha.enabled"},
		{"v1 refused", routesBase(t) + routingBGP, "routing: needs schema_version: 2"},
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
