// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// routingBase is the standalone example (LAN lan0 on 10.10.0.1/24, WAN wan0) as schema v2, plus the given routing section.
func routingBase(t testing.TB, routing string) string {
	t.Helper()
	return routesBase(t) + "\nschema_version: 2\n" + routing
}

// routingOSPF is a valid OSPF section on lan0 with md5 authentication; the cases replace one part of it.
const routingOSPF = `routing:
  ospf:
    enabled: true
    version: 2
    areas:
      - id: 0
        interfaces:
          - {name: lan0, type: broadcast, cost: 10, hello: 10, dead: 40, passive: false, auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf/lan0.key}}
    import: internal-in
    export: internal-out
  filters:
    - name: internal-in
      default: reject
      rules:
        - {match: 10.0.0.0/8, or_longer: true, action: accept}
        - {source: ospf, action: accept}
        - {set: {preference: 150, ospf_metric: 20}, action: accept}
    - name: internal-out
      rules:
        - {source: static, action: accept}
`

// TestRouting_RRTG1 covers the validation of the routing section, one rule per case.
func TestRouting_RRTG1(t *testing.T) {
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"valid OSPF with md5 key file", routingBase(t, routingOSPF), ""},
		{"valid router id and static export", routingBase(t, "routing:\n  router_id: 10.10.0.1\n  static: {export_routes: true}\n"), ""},
		{"v1 document refused", routesBase(t) + "routing:\n  router_id: 10.10.0.1\n", "routing: needs schema_version: 2"},
		{"unknown routing key", routingBase(t, "routing:\n  colour: red\n"), "routing.colour: unknown key"},
		{"router id not IPv4", routingBase(t, "routing:\n  router_id: 2001:db8::1\n"), "routing.router_id: must be an IPv4 address"},
		{"interface name unknown", strings.Replace(routingBase(t, routingOSPF), "{name: lan0, type", "{name: lan9, type", 1),
			"routing.ospf.areas[0].interfaces[0].name: no interface named lan9"},
		{"interface type enum", strings.Replace(routingBase(t, routingOSPF), "type: broadcast", "type: foo", 1),
			"routing.ospf.areas[0].interfaces[0].type: must be one of broadcast, ptp, nbma, ptmp, stub"},
		{"cost out of range", strings.Replace(routingBase(t, routingOSPF), "cost: 10", "cost: 0", 1),
			"routing.ospf.areas[0].interfaces[0].cost: must be an integer from 1 to 65535"},
		{"inline key refused", strings.Replace(routingBase(t, routingOSPF), "key_file: /etc/dmz/ospf/lan0.key", "key_file: /etc/dmz/ospf/lan0.key, key: s3cret", 1),
			"routing.ospf.areas[0].interfaces[0].auth.key: unknown key"},
		{"key file must be absolute", strings.Replace(routingBase(t, routingOSPF), "/etc/dmz/ospf/lan0.key", "ospf.lan0.key", 1),
			"routing.ospf.areas[0].interfaces[0].auth.key_file: must be an absolute path"},
		{"auth type md5 only", strings.Replace(routingBase(t, routingOSPF), "type: md5", "type: sha256", 1),
			"routing.ospf.areas[0].interfaces[0].auth.type: required: md5"},
		{"key id out of range", strings.Replace(routingBase(t, routingOSPF), "key_id: 1", "key_id: 256", 1),
			"routing.ospf.areas[0].interfaces[0].auth.key_id: must be an integer from 1 to 255"},
		{"duplicate filter name", routingBase(t, routingOSPF+"    - name: internal-out\n      rules: []\n"),
			"routing.filters[2].name: duplicate filter name internal-out"},
		{"filter name chars", routingBase(t, "routing:\n  filters:\n    - name: a b\n      rules: []\n"),
			"routing.filters[0].name: required: letters, digits, '_' and '-'"},
		{"filter names clash as BIRD symbols", routingBase(t, "routing:\n  filters:\n    - name: a-b\n      rules: []\n    - name: a_b\n      rules: []\n"),
			"routing.filters[1].name: clashes with another filter once '-' is read as '_' (the BIRD symbol)"},
		{"rule action required", routingBase(t, "routing:\n  filters:\n    - name: f\n      rules:\n        - {match: 10.0.0.0/8}\n"),
			"routing.filters[0].rules[0].action: required: accept or reject"},
		{"rule source enum", routingBase(t, "routing:\n  filters:\n    - name: f\n      rules:\n        - {source: kernel, action: accept}\n"),
			"routing.filters[0].rules[0].source: must be one of ospf, static, device, bgp"},
		{"rule prefix with host bits", routingBase(t, "routing:\n  filters:\n    - name: f\n      rules:\n        - {match: 10.0.0.1/8, action: accept}\n"),
			"routing.filters[0].rules[0].match:"},
		{"or_longer needs match", routingBase(t, "routing:\n  filters:\n    - name: f\n      rules:\n        - {or_longer: true, action: accept}\n"),
			"routing.filters[0].rules[0].or_longer: needs match"},
		{"referenced import filter exists", strings.Replace(routingBase(t, routingOSPF), "import: internal-in", "import: nope", 1),
			"routing.ospf.import: no filter named nope"},
		{"referenced export filter exists", strings.Replace(routingBase(t, routingOSPF), "export: internal-out", "export: nope", 1),
			"routing.ospf.export: no filter named nope"},
		{"area 0 required", strings.Replace(routingBase(t, routingOSPF), "id: 0", "id: 1", 1),
			"routing.ospf.areas: area 0 is required when ospf is enabled"},
		{"area id is 0 or dotted", strings.Replace(routingBase(t, routingOSPF), "id: 0", "id: 1.2", 1),
			"routing.ospf.areas[0].id: must be 0 or a dotted IPv4 id"},
		{"version 3 needs IPv6 interfaces", strings.Replace(routingBase(t, routingOSPF), "    version: 2", "    version: 3", 1),
			"routing.ospf.areas[0].interfaces[0].name: lan0 has no IPv6: version 3 needs IPv6 interfaces"},
		{"version 3 refuses md5 (IPsec)", strings.Replace(routingBase(t, routingOSPF), "    version: 2", "    version: 3", 1),
			"routing.ospf.areas[0].interfaces[0].auth: OSPFv3 authenticates with IPsec"},
		{"version must be 2 or 3", strings.Replace(routingBase(t, routingOSPF), "    version: 2", "    version: 4", 1),
			"routing.ospf.version: must be 2 or 3"},
		{"interface in one area only", routingBase(t, strings.Replace(routingOSPF,
			"      - id: 0\n        interfaces:\n          - {name: lan0",
			"      - id: 0\n        interfaces:\n          - {name: lan0, type: stub}\n      - id: 0.0.0.1\n        interfaces:\n          - {name: lan0", 1)),
			"routing.ospf.areas[1].interfaces[0].name: already in area 0"},
		{"OSPF with HA is refused (Q-SCOPE-1)", strings.Replace(routingBase(t, routingOSPF), "schema_version: 2", "schema_version: 2\nha: {enabled: true}", 1),
			"routing.ospf: is refused with ha.enabled: OSPF under HA is not rig-tested yet (Q-SCOPE-1)"},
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
