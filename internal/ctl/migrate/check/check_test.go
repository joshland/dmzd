// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
)

const fixtures = "../../../migrate/opnsense/testdata/"

// converted is the migrator's gateway.yml for a fixture: the deployed file of a cutover that changed nothing.
func converted(t *testing.T, fixture string) string {
	t.Helper()
	b, err := os.ReadFile(fixtures + fixture)
	if err != nil {
		t.Fatal(err)
	}
	res, err := opnsense.Convert(b, opnsense.Options{Source: fixture})
	if err != nil {
		t.Fatal(err)
	}
	return res.YAML
}

// edited applies old->new replacements to the converted file, writes it and builds the report.
func edited(t *testing.T, fixture string, live Live, edits ...string) *Report {
	t.Helper()
	y := converted(t, fixture)
	for i := 0; i+1 < len(edits); i += 2 {
		if !strings.Contains(y, edits[i]) {
			t.Fatalf("edit %q: not in the converted file", edits[i])
		}
		y = strings.Replace(y, edits[i], edits[i+1], 1)
	}
	p := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Build(fixtures+fixture, p, live)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func find(rep *Report, area, key string) (Row, bool) {
	for _, r := range rep.Rows {
		if r.Area == area && r.Key == key {
			return r, true
		}
	}
	return Row{}, false
}

func failing(rep *Report) []string {
	var out []string
	for _, r := range rep.Rows {
		if r.V.Failing() {
			out = append(out, fmt.Sprintf("%s %s [%s] %s | %s | %s", r.Area, r.Key, verdictShort[r.V], r.Sense, r.YML, r.Live))
		}
	}
	return out
}

func TestCompare_UnchangedFileHasNoDifferences(t *testing.T) {
	for _, tc := range []struct{ fx, want string }{
		{"pair.xml", ""}, {"nat-routes.xml", ""}, {"bgp.xml", ""}, {"he-tunnel.xml", ""}, {"lanvlan.xml", ""},
		{"pfsense.xml", "wan 198.51.100.2 [conflict] wan.address | wan.address | "}, // a /30 WAN has no free address: the duplicate stays, flagged
	} {
		fx := tc.fx
		t.Run(fx, func(t *testing.T) {
			rep := edited(t, fx, nil)
			if f := failing(rep); len(f) > 0 {
				t.Fatalf("an unchanged file has differences:\n%s", strings.Join(f, "\n"))
			}
			if rep.Count(OK) == 0 {
				t.Fatal("no OK rows: nothing was compared")
			}
		})
	}
}

func TestCompare_Differences(t *testing.T) {
	for _, tc := range []struct {
		name, area, key string
		want            Verdict
		edits           []string
	}{
		{"dhcp range", "dhcp", "lan0 10.20.0.0/24 dhcp range", Differs, []string{"range: 10.20.0.100 - 10.20.0.199", "range: 10.20.0.100 - 10.20.0.150"}},
		{"reservation address", "dhcp", "reservation aa:bb:cc:00:00:01", Differs, []string{"ip: 10.20.0.50", "ip: 10.20.0.51"}},
		{"reservation gone", "dhcp", "reservation aa:bb:cc:00:00:01", Missing, []string{"    reservations:\n    - hostname: printer\n      mac: aa:bb:cc:00:00:01\n      ip: 10.20.0.50\n", ""}},
		{"port forward gone", "port forward", "tcp/443", Missing, []string{"  - proto: tcp\n    port: 443\n    to: 10.20.0.70\n", ""}},
		{"port forward target", "port forward", "tcp/2222", Differs, []string{"  - proto: tcp\n    port: 2222\n    to: 10.20.0.60\n    to_port: 22", "  - proto: tcp\n    port: 2222\n    to: 10.20.0.60\n    to_port: 23"}},
		{"zone address moved", "zone", "lan0 10.20.0.0/24 address", Differs, []string{"address: 10.20.0.2/24", "address: 10.20.0.4/24"}},
		{"zone address carried", "zone", "lan0 10.20.0.0/24 address", OK, []string{"  address: 10.20.0.2/24\n", "  address: 10.20.0.4/24\n  secondary: [10.20.0.2/24]\n"}},
		{"zone gone", "zone", "guest-net 10.30.0.0/24 address", Missing, []string{"- link: guest-net\n  address: 10.30.0.2/24\n  dhcp:\n    enabled: false\n  dns:\n    enabled: true\n", ""}},
		{"dns address", "dns", "nas.lab.example", Differs, []string{"      - 10.20.0.81", "      - 10.20.0.82"}},
		{"lan_to_wan", "firewall", "lan_to_wan", Differs, []string{"lan_to_wan: allow", "lan_to_wan: deny"}},
		{"vip", "ha", "vip.lan", Differs, []string{"lan: 10.20.0.1/24", "lan: 10.20.0.9/24"}},
		{"extra route", "route", "10.99.0.0/16", Extra, []string{"firewall:\n", "routes:\n- to: 10.99.0.0/16\n  via: 10.20.0.9\nfirewall:\n"}},
		{"wan gateway", "wan", "gateway", Differs, []string{"gateway: 203.0.113.1", "gateway: 203.0.113.4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := edited(t, "pair.xml", nil, tc.edits...)
			r, ok := find(rep, tc.area, tc.key)
			if !ok {
				t.Fatalf("no row %s %q", tc.area, tc.key)
			}
			if r.V != tc.want {
				t.Fatalf("%s %q: %s, want %s (%+v)", tc.area, tc.key, verdictShort[r.V], verdictShort[tc.want], r)
			}
			if rep.Failing() != tc.want.Failing() {
				t.Fatalf("failing %v, want %v: %v", rep.Failing(), tc.want.Failing(), failing(rep))
			}
		})
	}
}

func TestCompare_CarriedAddressSaysWhere(t *testing.T) {
	rep := edited(t, "pair.xml", nil, "  address: 10.20.0.2/24\n", "  address: 10.20.0.4/24\n  secondary: [10.20.0.2/24]\n")
	r, _ := find(rep, "zone", "lan0 10.20.0.0/24 address")
	if !strings.Contains(r.Why, "lan lan0 secondary") {
		t.Fatalf("why %q does not say where the address went", r.Why)
	}
}

// A filter rule is one row each; the default LAN rule is OK only while gateway.yml lets the LANs out.
func TestRules_OneRowPerRuleAndTheDefaultLANRule(t *testing.T) {
	rep := edited(t, "pair.xml", nil)
	// report-170: the default LAN rule is lan_to_wan: allow and, beside a second zone, a rule to it
	if r, _ := find(rep, "filter rule", "lan #1"); r.V != OK || !strings.HasPrefix(r.YML, "lan_to_wan: allow; rule r-") || !strings.Contains(r.YML, "to=[") {
		t.Fatalf("default LAN rule: %+v", r)
	}
	// R-FW-59: the migrator writes the WAN rule; the check finds it in gateway.yml by its id
	if r, _ := find(rep, "filter rule", "wan #1"); r.V != OK || !strings.Contains(r.Sense, `block tcp any -> any "odd"`) || !strings.Contains(r.YML, "action=block proto=tcp") {
		t.Fatalf("wan rule: %+v", r)
	}
	if r, _ := find(edited(t, "pair.xml", nil, "    action: block\n    proto: tcp\n    comment: odd", "    action: pass\n    proto: tcp\n    comment: odd"), "filter rule", "wan #1"); r.V != Differs || !strings.Contains(r.Why, "action=block") {
		t.Fatalf("wan rule changed in gateway.yml: %+v", r)
	}
	if r, _ := find(edited(t, "pair.xml", nil, "id: r-7d707d0b", "id: r-renamed"), "filter rule", "wan #1"); r.V != Missing || !strings.Contains(r.Why, "r-7d707d0b") {
		t.Fatalf("wan rule not in gateway.yml under its id: %+v", r)
	}
	for _, r := range rep.Rows {
		if r.Area == "filter rules" {
			t.Fatalf("the migrator's summary row is kept beside the per-rule rows: %+v", r)
		}
	}
	rep = edited(t, "pair.xml", nil, "lan_to_wan: allow", "lan_to_wan: deny")
	if r, _ := find(rep, "filter rule", "lan #1"); r.V != Differs || !strings.Contains(r.Why, "lan_to_wan is not allow") {
		t.Fatalf("default LAN rule with lan_to_wan deny: %+v", r)
	}
}

// pfSense keeps its rules in the legacy list (filter/rule); both the check and the migrator read it (report-53).
func TestRules_LegacyListIsRead(t *testing.T) {
	b, err := os.ReadFile(fixtures + "pfsense.xml")
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseXML(b)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules(root)
	if len(rs) != 1 || !rs[0].lanAny || rs[0].src != "lan" || rs[0].descr != "Default allow LAN to any" {
		t.Fatalf("legacy rules: %+v", rs)
	}
	// report-53 fixed: the migrator reads the legacy list too, so the converted file allows the LANs out and the rule is covered
	rep := edited(t, "pfsense.xml", nil)
	if r, ok := find(rep, "filter rule", rs[0].iface+" #1"); !ok || r.V != OK || !strings.HasPrefix(r.YML, "lan_to_wan: allow") {
		t.Fatalf("the legacy LAN rule: %+v", r)
	}
}

func TestRules_DisabledAreLeftOut(t *testing.T) {
	root, err := parseXML([]byte(`<opnsense><interfaces><lan><ipaddr>10.0.0.1</ipaddr><descr>LAN</descr></lan></interfaces>
<filter><rule><type>block</type><interface>lan</interface><disabled></disabled></rule><rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol>
<source><address>10.0.0.5</address><not/></source><destination><network>wanip</network><port>22</port></destination><descr>x</descr></rule></filter>
<OPNsense><Firewall><Filter><rules><rule><enabled>0</enabled><action>pass</action></rule></rules></Filter></Firewall></OPNsense></opnsense>`))
	if err != nil {
		t.Fatal(err)
	}
	rs := rules(root)
	if len(rs) != 1 || rs[0].text() != `pass tcp !10.0.0.5 -> wanip:22 "x"` || rs[0].iface != "lan" {
		t.Fatalf("rules: %+v", rs)
	}
}

// fake is the running system of a pair.xml cutover that went right.
type fake struct {
	addrs  map[string][]string
	routes []liveRoute
	nft    string
	kea    keaConf
	dns    map[string][]string
	bird   map[string]string
	units  map[string]string
}

func goodPair() *fake {
	return &fake{
		addrs: map[string][]string{"wan0": {"203.0.113.2/29", "203.0.113.3/29"}, "lan0": {"10.20.0.2/24", "10.20.0.1/24"}, "guest-net": {"10.30.0.2/24"}},
		nft: strings.Join([]string{
			`iifname "wan0" ip daddr { 203.0.113.2 } tcp dport 80 counter packets 12 bytes 720 dnat ip to 10.20.0.70:80 comment "port forward tcp/80"`,
			`iifname "wan0" ip daddr { 203.0.113.2 } tcp dport 443 counter packets 0 bytes 0 dnat ip to 10.20.0.70:443 comment "port forward tcp/443"`,
			`iifname "wan0" ip daddr { 203.0.113.2 } tcp dport 2222 counter packets 0 bytes 0 dnat ip to 10.20.0.60:22 comment "port forward tcp/2222"`,
			`iifname "wan0" ip daddr { 203.0.113.2 } udp dport 2222 counter packets 0 bytes 0 dnat ip to 10.20.0.60:22 comment "port forward udp/2222"`,
		}, "\n"),
		kea:   keaConf{Pools: map[string][]string{"10.20.0.0/24": {"10.20.0.100 - 10.20.0.199"}}, Reservations: map[string]string{"aa:bb:cc:00:00:01": "10.20.0.50"}},
		dns:   map[string][]string{"nas.lab.example": {"10.20.0.80", "10.20.0.81"}},
		units: map[string]string{},
	}
}

func (f *fake) Addrs() (map[string][]string, error) { return f.addrs, nil }
func (f *fake) Routes() ([]liveRoute, error)        { return f.routes, nil }
func (f *fake) Ruleset() (string, error)            { return f.nft, nil }
func (f *fake) Kea() (keaConf, error)               { return f.kea, nil }
func (f *fake) Bird() (map[string]string, error)    { return f.bird, nil }
func (f *fake) Lookup(n string) ([]string, error) {
	if a, ok := f.dns[n]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no such host")
}
func (f *fake) Active(u string) string {
	if s, ok := f.units[u]; ok {
		return s
	}
	return "active"
}

func TestLive_GoodCutoverHasNoFindings(t *testing.T) {
	rep := edited(t, "pair.xml", goodPair())
	if f := failing(rep); len(f) > 0 {
		t.Fatalf("findings on a good cutover:\n%s", strings.Join(f, "\n"))
	}
	if r, _ := find(rep, "port forward", "tcp/80"); r.Live != "nft dnat 10.20.0.70, 12 packets" {
		t.Fatalf("forward live: %q", r.Live)
	}
	if r, _ := find(rep, "port forward", "tcp/2222"); r.Live != "nft dnat 10.20.0.60:22, 0 packets" {
		t.Fatalf("forward to another port, live: %q", r.Live)
	}
	if r, _ := find(rep, "service", "keepalived.service"); r.V != OK {
		t.Fatalf("keepalived: %+v", r)
	}
}

func TestLive_Findings(t *testing.T) {
	for _, tc := range []struct {
		name, area, key, live string
		want                  Verdict
		mut                   func(*fake)
	}{
		{"address", "zone", "guest-net 10.30.0.0/24 address", "not on any interface", NotLive, func(f *fake) { delete(f.addrs, "guest-net") }},
		{"forward", "port forward", "tcp/443", "no nft dnat rule", NotLive, func(f *fake) { f.nft = strings.ReplaceAll(f.nft, "dport 443", "dport 4443") }},
		{"forward to the wrong host", "port forward", "tcp/80", "no nft dnat rule", NotLive, func(f *fake) { f.nft = strings.ReplaceAll(f.nft, "10.20.0.70:80", "10.20.0.71:80") }},
		{"reservation", "dhcp", "reservation aa:bb:cc:00:00:01", "not in the kea config", NotLive, func(f *fake) { f.kea.Reservations = map[string]string{} }},
		{"pool", "dhcp", "lan0 10.20.0.0/24 dhcp range", "kea pool 10.20.0.100 - 10.20.0.150", NotLive, func(f *fake) {
			f.kea.Pools["10.20.0.0/24"] = []string{"10.20.0.100 - 10.20.0.150"}
		}},
		{"dns", "dns", "nas.lab.example", "resolves 10.20.0.80", NotLive, func(f *fake) { f.dns["nas.lab.example"] = []string{"10.20.0.80"} }},
		{"one vip of two", "ha", "vip.lan", "not on any interface", NotLive, func(f *fake) { f.addrs["lan0"] = []string{"10.20.0.2/24"} }},
		{"standby holds none", "ha", "vip.lan", "not held: this node is the standby (run `dmzctl migrate check` on the active node for the VIPs)", OK, func(f *fake) {
			f.addrs["lan0"], f.addrs["wan0"] = []string{"10.20.0.2/24"}, []string{"203.0.113.2/29"}
		}},
		{"service", "service", "kea-dhcp4.service", "failed", NotLive, func(f *fake) { f.units["kea-dhcp4.service"] = "failed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodPair()
			tc.mut(f)
			rep := edited(t, "pair.xml", f)
			r, ok := find(rep, tc.area, tc.key)
			if !ok {
				t.Fatalf("no row %s %q", tc.area, tc.key)
			}
			if r.V != tc.want || r.Live != tc.live {
				t.Fatalf("%s %q: %s live %q, want %s live %q", tc.area, tc.key, verdictShort[r.V], r.Live, verdictShort[tc.want], tc.live)
			}
		})
	}
}

func TestLive_RoutesAndBGP(t *testing.T) {
	f := goodPair()
	f.routes = []liveRoute{{Dst: "10.88.0.0/16", Gateway: "10.20.0.9", Table: "main"}}
	f.bird = map[string]string{"10.20.0.11": "Established"}
	f.addrs = map[string][]string{"wan0": {"203.0.113.2/29"}, "lan0": {"10.20.0.2/24"}}
	rep := edited(t, "nat-routes.xml", f)
	if r, _ := find(rep, "route", "10.88.0.0/16"); r.V != OK || r.Live != "via 10.20.0.9 (table main)" {
		t.Fatalf("route: %+v", r)
	}
	if r, _ := find(rep, "route", "10.78.0.0/16"); r.V != NotLive || r.Live != "no route" {
		t.Fatalf("route not in the kernel: %+v", r)
	}
	if r, _ := find(rep, "snat", "10.20.0.0/24 to 198.51.100.0/24"); r.V != NotLive || r.Live != "no nft snat rule" {
		t.Fatalf("snat: %+v", r)
	}
}

func TestParseBird(t *testing.T) {
	out := parseBird(`BIRD 2.15 ready.
Name       Proto      Table      State  Since         Info
dmzbgp_core BGP       ---        up     2026-11-23 10:00:01  Established
  BGP state:          Established
    Neighbor address: 10.0.0.11
    Neighbor AS:      65011
dmzbgp_pve BGP        ---        start  10:00:01.123  Active        Socket: Connection refused
  BGP state:          Active
    Neighbor address: 10.0.0.240
kernel1    Kernel     master4    up     10:00:01
`)
	if len(out) != 2 || out["10.0.0.11"] != "Established" || out["10.0.0.240"] != "Active" {
		t.Fatalf("parseBird: %v", out)
	}
}

func TestParseKea_TheGoldenConfig(t *testing.T) {
	b, err := os.ReadFile("../../../../reference/golden/gateway-dns/etc__kea__kea-dhcp4.conf")
	if err != nil {
		t.Fatal(err)
	}
	k, err := parseKea(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Pools) == 0 || k.Reservations["aa:bb:cc:00:00:01"] != "10.20.0.20" {
		t.Fatalf("kea: %+v", k)
	}
}

// parallelPair is pair.xml converted and set up beside the box in service the way Q-MIG-5 decision 3 says: own zone and WAN addresses, the
// export's CARP addresses left out, DHCP off.
var parallelPair = []string{
	"address: 10.20.0.2/24", "address: 10.20.0.5/24",
	"address: 10.30.0.2/24", "address: 10.30.0.5/24",
	"address: 203.0.113.2/29", "address: 203.0.113.4/29",
	"    wan: 203.0.113.3/29\n", "",
	"    lan: 10.20.0.1/24\n", "",
	"  dhcp:\n    enabled: true\n", "  dhcp:\n    enabled: false\n",
}

// R-MIG-17, Q-MIG-5 decision 1: the posture comes from the addresses; beside the box in service the report lists what would disturb it.
func TestCheck_RMIG17_Posture(t *testing.T) {
	type want struct {
		area, key string
		v         Verdict
		why       string // a substring of the row's reason
	}
	for _, tc := range []struct {
		name, fixture string
		edits         []string
		beside        bool
		rows          []want
		noConflict    bool
	}{
		{name: "the export's addresses: a cutover", fixture: "pair.xml", noConflict: true},
		{name: "a changed address that keeps the export's VIP in the network: still a cutover, the address differs", fixture: "pair.xml",
			edits: []string{"address: 10.20.0.2/24", "address: 10.20.0.5/24"}, noConflict: true,
			rows: []want{{"zone", "lan0 10.20.0.0/24 address", Differs, "lose it at the cutover"}}},
		{name: "one zone of its own: beside, every shared address and DHCP is a conflict", fixture: "pair.xml", beside: true,
			edits: []string{"address: 10.30.0.2/24", "address: 10.30.0.5/24"},
			rows: []want{
				{"zone", "10.20.0.2", Conflict, "duplicate"}, {"wan", "203.0.113.2", Conflict, "duplicate"},
				{"ha", "10.20.0.1", Conflict, "duplicate"}, {"ha", "203.0.113.3", Conflict, "duplicate"},
				{"dhcp", "lan0 10.20.0.0/24", Conflict, "two DHCP servers"},
				{"zone", "guest-net 10.30.0.0/24 address", OK, "own address"},
			}},
		{name: "the Q-MIG-5 parallel defaults: nothing conflicts, the differences say why", fixture: "pair.xml", beside: true, edits: parallelPair, noConflict: true,
			rows: []want{
				{"zone", "lan0 10.20.0.0/24 address", OK, "own address"}, {"wan", "address", OK, "own address"},
				{"ha", "vip.lan", OK, "left out"}, {"ha", "vip.wan", OK, "left out"},
				{"dhcp", "lan0 10.20.0.0/24 dhcp range", OK, "DHCP off"},
			}},
		{name: "the HE tunnel on beside the box", fixture: "he-tunnel.xml", beside: true,
			edits: []string{"address: 10.20.0.1/24", "address: 10.20.0.5/24"},
			rows:  []want{{"wan", "ipv6.tunnel", Conflict, "wan.ipv6.tunnel.enabled: false"}}},
		{name: "the HE tunnel off beside the box", fixture: "he-tunnel.xml", beside: true, noConflict: true,
			edits: []string{"address: 10.20.0.1/24", "address: 10.20.0.5/24", "      type: he\n", "      type: he\n      enabled: false\n"}},
		{name: "BGP neighbours kept beside the box are flagged", fixture: "bgp.xml", beside: true,
			edits: []string{"address: 10.20.0.1/24", "address: 10.20.0.5/24", "address: 203.0.113.2/29", "address: 203.0.113.4/29"}, noConflict: true,
			rows: []want{{"bgp", "neighbor 10.20.0.10", OK, "accept this node's address"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := edited(t, tc.fixture, nil, tc.edits...)
			if got := len(rep.Beside) > 0; got != tc.beside {
				t.Fatalf("beside %v (%v), want %v", got, rep.Beside, tc.beside)
			}
			if tc.noConflict && rep.Count(Conflict) > 0 {
				t.Errorf("conflicts: %s", strings.Join(failing(rep), "\n"))
			}
			for _, w := range tc.rows {
				var hit bool
				for _, r := range rep.Rows {
					if r.Area == w.area && r.Key == w.key && r.V == w.v && strings.Contains(r.Why, w.why) {
						hit = true
					}
				}
				if !hit {
					t.Errorf("no %s row %s %q (%q); report:\n%s", verdictShort[w.v], w.area, w.key, w.why, rep.Text(true))
				}
			}
		})
	}
}

// R-MIG-17: the reservations of a zone with DHCP off stay in the file and are not looked for in the running Kea.
func TestCheck_RMIG17_ParallelLiveDHCPOff(t *testing.T) {
	f := goodPair()
	f.addrs = map[string][]string{"wan0": {"203.0.113.4/29"}, "lan0": {"10.20.0.5/24"}, "guest-net": {"10.30.0.5/24"}}
	f.kea = keaConf{}
	f.nft = strings.ReplaceAll(f.nft, "203.0.113.2", "203.0.113.4")
	f.units["kea-dhcp4.service"] = "inactive"
	rep := edited(t, "pair.xml", f, parallelPair...)
	if bad := failing(rep); len(bad) > 0 {
		t.Fatalf("a parallel node set up as decided has findings:\n%s", strings.Join(bad, "\n"))
	}
	if !strings.Contains(rep.Text(false), "posture: beside the box in service (parallel): lan0 10.20.0.0/24 has 10.20.0.5, the export 10.20.0.2; guest-net") {
		t.Fatalf("posture line:\n%s", rep.Text(false))
	}
}

// R-MIG-16, R-MIG-17: the parallel file the migrator writes (parallel.Defaults on the proposals) is beside the box and has nothing to act on:
// no conflict, no difference, nothing missing.
func TestCheck_RMIG16_ParallelFileIsClean(t *testing.T) {
	for _, tc := range []struct{ fx, want string }{
		{"pair.xml", ""}, {"nat-routes.xml", ""}, {"bgp.xml", ""}, {"he-tunnel.xml", ""}, {"lanvlan.xml", ""},
		{"pfsense.xml", "wan 198.51.100.2 [conflict] wan.address | wan.address | "}, // a /30 WAN has no free address: the duplicate stays, flagged
	} {
		fx := tc.fx
		t.Run(fx, func(t *testing.T) {
			in := converted(t, fx)
			doc, err := config.Parse([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			out, _, err := parallel.Defaults(in, parallel.Propose(doc))
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), "gateway.yml")
			if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, err := Build(fixtures+fx, p, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Beside) == 0 {
				t.Errorf("not beside the box")
			}
			if bad := strings.Join(failing(rep), "\n"); bad != tc.want {
				t.Errorf("findings:\n%s\nwant:\n%s", bad, tc.want)
			}
		})
	}
}

// R-MIG-17: nftables.service is inactive by design on a dmzd node (the apply enables it for the boot and loads the ruleset itself): OK when
// table inet dmz is loaded, NOT LIVE when it is not.
func TestLive_RMIG17_NftablesInactiveByDesign(t *testing.T) {
	for _, tc := range []struct {
		name, nft string
		want      Verdict
	}{
		{"ruleset loaded", "table inet dmz {\n", OK},
		{"no ruleset", "", NotLive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodPair()
			f.nft = tc.nft + f.nft
			f.units["nftables.service"] = "inactive"
			rep := edited(t, "pair.xml", f)
			if r, _ := find(rep, "service", "nftables.service"); r.V != tc.want {
				t.Errorf("%+v, want %s", r, verdictShort[tc.want])
			}
		})
	}
}

// R-MIG-17, Q-MIG-5 decision 3: beside the box, a BGP session that is not up waits for the peer: a REVIEW row, not NOT LIVE.
func TestLive_RMIG17_BesideBGPWaitsForThePeer(t *testing.T) {
	f := goodPair()
	f.bird = map[string]string{"10.20.0.10": "Active", "10.20.0.11": "Established"}
	rep := edited(t, "bgp.xml", f, "address: 10.20.0.1/24", "address: 10.20.0.5/24", "address: 203.0.113.2/29", "address: 203.0.113.4/29")
	if r, _ := find(rep, "bgp", "neighbor 10.20.0.10"); r.V != Review || !strings.Contains(r.Why, "peer also accepts") {
		t.Errorf("down: %+v", r)
	}
	if r, _ := find(rep, "bgp", "neighbor 10.20.0.11"); r.V != OK {
		t.Errorf("up: %+v", r)
	}
	// a cutover keeps NOT LIVE for a session that is down
	rep = edited(t, "bgp.xml", f)
	if r, _ := find(rep, "bgp", "neighbor 10.20.0.10"); r.V != NotLive {
		t.Errorf("cutover, down: %+v", r)
	}
}

// R-MIG-17: the default LAN rule written with an alias as the source, for IPv4 or IPv6 (the field export's "Default allow LAN to any" on
// InternalNets and InternalNets6), is covered by lan_to_wan: allow, with the reason; a rule to a host is not.
func TestRules_RMIG17_AliasSourceDefaultLANRule(t *testing.T) {
	root, err := parseXML([]byte(`<opnsense><interfaces><lan><ipaddr>10.0.0.1</ipaddr></lan></interfaces><OPNsense><Firewall><Filter><rules>
<rule><interface>lan</interface><action>pass</action><ipprotocol>inet</ipprotocol><source_net>InternalNets</source_net><destination_net>any</destination_net></rule>
<rule><interface>lan</interface><action>pass</action><ipprotocol>inet6</ipprotocol><source_net>InternalNets6</source_net><destination_net>any</destination_net></rule>
<rule><interface>lan</interface><action>pass</action><source_net>InternalNets</source_net><destination_net>10.9.9.9</destination_net></rule>
</rules></Filter></Firewall></OPNsense></opnsense>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fw   string
		want []Verdict
	}{
		{"firewall: {lan_to_wan: allow}\n", []Verdict{OK, OK, ByHand}},
		{"firewall: {lan_to_wan: deny}\n", []Verdict{ByHand, ByHand, ByHand}},
	} {
		dep, err := config.Parse([]byte(tc.fw))
		if err != nil {
			t.Fatal(err)
		}
		rows := ruleRows(root, nil, dep, nil)
		if len(rows) != 3 {
			t.Fatalf("%d rows", len(rows))
		}
		for i, r := range rows {
			if r.V != tc.want[i] || (r.V == OK && !strings.Contains(r.Why, "is the LAN's own networks")) {
				t.Errorf("%s rule %d: %+v", tc.fw, i, r)
			}
		}
	}
}

// R-FW-59: a rule the migrator writes disabled is REVIEW while gateway.yml keeps it disabled, OK once enabled; a floating rule is BY HAND with the
// reason the migrator gives.
func TestRules_RFW59_DisabledAndNotMigrated(t *testing.T) {
	b, err := os.ReadFile(fixtures + "pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "</rules></Filter>", `
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>lan</source_net><destination_net>any</destination_net><gateway>WAN_GW</gateway><description>policy</description></rule>
        <rule><enabled>1</enabled><action>block</action><interface>lan,wan</interface><floating>1</floating><description>floaty</description></rule>
      </rules></Filter>`, 1)
	dir := t.TempDir()
	exp := filepath.Join(dir, "pair.xml")
	if err := os.WriteFile(exp, []byte(x), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := opnsense.Convert([]byte(x), opnsense.Options{Source: "pair.xml"})
	if err != nil {
		t.Fatal(err)
	}
	build := func(y string) *Report {
		p := filepath.Join(dir, "gateway.yml")
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := Build(exp, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	byText := func(rep *Report, text string) Row {
		for _, r := range rep.Rows {
			if r.Area == "filter rule" && strings.Contains(r.Sense, text) {
				return r
			}
		}
		t.Fatalf("no row for %q", text)
		return Row{}
	}
	rep := build(res.YAML)
	if r := byText(rep, `"policy"`); r.V != Review || !strings.Contains(r.Why, "a gateway") {
		t.Errorf("the disabled rule: %+v", r)
	}
	if r := byText(rep, `"floaty"`); r.V != ByHand || !strings.Contains(r.Why, "floating") {
		t.Errorf("the floating rule: %+v", r)
	}
	if r := byText(build(strings.Replace(res.YAML, "    comment: policy\n    enabled: false\n", "    comment: policy\n", 1)), `"policy"`); r.V != OK || !strings.Contains(r.Why, "enables it") {
		t.Errorf("the rule enabled in gateway.yml: %+v", r)
	}

	// A unit migrated before R-FW-59 has no firewall.rules: its rules stay BY HAND, and nothing fails on them; one rule in the file and the
	// comparison by id is back.
	var kept []string
	in := false
	for _, l := range strings.SplitAfter(res.YAML, "\n") {
		switch {
		case l == "  rules:\n":
			in = true
			continue
		case in && (strings.HasPrefix(l, "  - ") || strings.HasPrefix(l, "    ")):
			continue
		}
		in = false
		kept = append(kept, l)
	}
	old := strings.Join(kept, "")
	if strings.Contains(old, "  rules:") || !strings.Contains(res.YAML, "  rules:") {
		t.Fatal("the test did not remove firewall.rules")
	}
	rep = build(old)
	if r := byText(rep, `"policy"`); r.V != ByHand || !strings.Contains(r.Why, "migrated before filter rules") {
		t.Errorf("the disabled rule on an older unit: %+v", r)
	}
	for _, r := range rep.Rows {
		if r.Area == "filter rule" && (r.V == Missing || r.V == Review) {
			t.Errorf("an older unit's rule fails: %+v", r)
		}
	}
	if r := byText(build(strings.Replace(old, "firewall:\n", "firewall:\n  rules: []\n", 1)), `"policy"`); r.V != Review {
		t.Errorf("with firewall.rules present the rule is compared again: %+v", r)
	}
}

// TestRules_RFW59_AliasesAndGroups: migrate check compares the export's aliases and interface groups by name with gateway.yml's (type and items as
// a set; a group's interfaces as a set): OK as migrated, DIFFERS when an item changed, EXTRA when gateway.yml adds one; a gateway.yml without
// firewall.rules (migrated before rules were) lists none of them.
func TestRules_RFW59_AliasesAndGroups(t *testing.T) {
	b, err := os.ReadFile(fixtures + "pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "</rules></Filter>", `
        <rule><enabled>1</enabled><action>block</action><interface>Inside</interface><ipprotocol>inet</ipprotocol><source_net>any</source_net><destination_net>bad_nets</destination_net><description>bad</description></rule>
      </rules></Filter>`, 1)
	x = strings.Replace(x, "<alias><enabled>1</enabled><name>web01</name>", `<alias><enabled>1</enabled><name>bad_nets</name><type>network</type><content>198.18.0.0/15
203.0.113.0/24</content></alias>
        <alias><enabled>1</enabled><name>web01</name>`, 1)
	x = strings.Replace(x, "</opnsense>", "<ifgroups><ifgroupentry><ifname>Inside</ifname><members>lan opt1</members></ifgroupentry></ifgroups>\n</opnsense>", 1)
	dir := t.TempDir()
	exp := filepath.Join(dir, "pair.xml")
	if err := os.WriteFile(exp, []byte(x), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := opnsense.Convert([]byte(x), opnsense.Options{Source: "pair.xml"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.YAML, "bad_nets") || !strings.Contains(res.YAML, "    inside:") {
		t.Fatalf("the migrator wrote no alias or group:\n%s", res.YAML)
	}
	row := func(y, area, key string) (Row, bool) {
		p := filepath.Join(dir, "gateway.yml")
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := Build(exp, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rep.Rows {
			if r.Area == area && r.Key == key {
				return r, true
			}
		}
		return Row{}, false
	}
	tests := []struct {
		name, yml, area, key string
		want                 Verdict
	}{
		{"the alias as migrated", res.YAML, "alias", "bad_nets", OK},
		{"an item changed", strings.Replace(res.YAML, "198.18.0.0/15", "198.19.0.0/16", 1), "alias", "bad_nets", Differs},
		{"the group as migrated (its name lowercased)", res.YAML, "interface group", "inside", OK},
		{"an alias gateway.yml adds", strings.Replace(res.YAML, "  aliases:\n", "  aliases:\n  - {name: extra_one, type: host, items: [10.9.9.9]}\n", 1), "alias", "extra_one", Extra},
	}
	for _, tc := range tests {
		r, ok := row(tc.yml, tc.area, tc.key)
		if !ok || r.V != tc.want {
			t.Errorf("%s: %+v (found %v), want %v", tc.name, r, ok, tc.want)
		}
	}
	swapped := strings.NewReplacer("198.18.0.0/15", "203.0.113.0/24", "203.0.113.0/24", "198.18.0.0/15").Replace(res.YAML)
	if r, ok := row(swapped, "alias", "bad_nets"); !ok || r.V != OK {
		t.Errorf("items in another order: %+v, want OK", r)
	}
	var kept []string
	in := false
	for _, l := range strings.SplitAfter(res.YAML, "\n") {
		if l == "  rules:\n" {
			in = true
			continue
		}
		if in && (strings.HasPrefix(l, "  - ") || strings.HasPrefix(l, "    ")) {
			continue
		}
		in = false
		kept = append(kept, l)
	}
	if _, ok := row(strings.Join(kept, ""), "alias", "bad_nets"); ok {
		t.Error("a gateway.yml without firewall.rules lists the aliases")
	}
}

// TestMigratorRows_RMIG24_OffIsNoRow: what the export had off or empty is no work for the cutover: no BY HAND row; an unmapped item still is one.
func TestMigratorRows_RMIG24_OffIsNoRow(t *testing.T) {
	rows := migratorRows(opnsense.Report{Items: []opnsense.Item{
		{Level: opnsense.Off, Area: "plugins and services", Text: "disabled in the export: IDS"},
		{Level: opnsense.Unmapped, Area: "plugins and services", Text: "enabled in the export and not migrated: Syslog"},
	}})
	if len(rows) != 1 || rows[0].V != ByHand || !strings.Contains(rows[0].Sense, "Syslog") {
		t.Fatalf("rows = %+v, want one BY HAND row for Syslog", rows)
	}
}

// R-MIG-17: before the takeover (dmzd.service not running) the NOT LIVE group lists the services and counts the rest in one line; --verbose and a
// running daemon list every row (field, 2026-12-22: 161 NOT LIVE rows hid the 7 that mattered).
func TestText_RMIG17_NotLiveBeforeTheTakeoverIsOneLine(t *testing.T) {
	rows := []Row{
		{V: NotLive, Area: "service", Key: "dmzd.service", YML: "the daemon", Live: "inactive"},
		{V: NotLive, Area: "service", Key: "bird.service", YML: "routing", Live: "inactive"},
		{V: NotLive, Area: "dns", Key: "a.example", YML: "10.0.0.1", Live: "lookup failed"},
		{V: NotLive, Area: "route", Key: "10.11.0.0/16", YML: "via 10.0.0.1", Live: "no route"},
		{V: Differs, Area: "filter rule", Key: "lan #3", Why: "the one that matters"},
	}
	for _, tc := range []struct {
		name      string
		daemonUp  bool
		verbose   bool
		want, not []string
	}{
		{"daemon down", false, false, []string{"bird.service", "(2 more: dmzd is not running on this node yet", "the one that matters"}, []string{"a.example", "10.11.0.0/16"}},
		{"daemon down, verbose", false, true, []string{"a.example", "10.11.0.0/16"}, []string{"more: dmzd is not running"}},
		{"daemon up", true, false, []string{"a.example", "10.11.0.0/16"}, []string{"more: dmzd is not running"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := &Report{Product: "OPNsense", LiveChecked: true}
			for _, r := range rows {
				if tc.daemonUp && r.Key == "dmzd.service" {
					r.V, r.Live = OK, "active"
				}
				rep.add(r)
			}
			out := rep.Text(tc.verbose)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("has %q:\n%s", w, out)
				}
			}
		})
	}
}
