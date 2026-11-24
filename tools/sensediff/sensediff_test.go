// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

const fixtures = "../../internal/migrate/opnsense/testdata/"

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
	rep, err := build(fixtures+fixture, p, live)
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
	for _, fx := range []string{"pair.xml", "nat-routes.xml", "bgp.xml", "pfsense.xml", "he-tunnel.xml", "lanvlan.xml"} {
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
	if r, _ := find(rep, "filter rule", "lan #1"); r.V != OK || r.YML != "lan_to_wan: allow" {
		t.Fatalf("default LAN rule: %+v", r)
	}
	if r, _ := find(rep, "filter rule", "wan #1"); r.V != ByHand || !strings.Contains(r.Sense, `block tcp any -> any "odd"`) {
		t.Fatalf("wan rule: %+v", r)
	}
	for _, r := range rep.Rows {
		if r.Area == "filter rules" {
			t.Fatalf("the migrator's summary row is kept beside the per-rule rows: %+v", r)
		}
	}
	rep = edited(t, "pair.xml", nil, "lan_to_wan: allow", "lan_to_wan: deny")
	if r, _ := find(rep, "filter rule", "lan #1"); r.V != ByHand {
		t.Fatalf("default LAN rule with lan_to_wan deny: %+v", r)
	}
}

// pfSense keeps its rules in the legacy list (filter/rule), which the migrator does not read (report-53): they are listed anyway.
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
	rep := edited(t, "pfsense.xml", nil)
	if r, ok := find(rep, "filter rule", rs[0].iface+" #1"); !ok || r.V != ByHand {
		t.Fatalf("the legacy LAN rule against lan_to_wan deny: %+v", r)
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
		{"standby holds none", "ha", "vip.lan", "not held: this node is the standby (run sense-diff on the active node for the VIPs)", OK, func(f *fake) {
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
	b, err := os.ReadFile("../../reference/golden/gateway-dns/etc__kea__kea-dhcp4.conf")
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

func TestCLI_ExitStatus(t *testing.T) {
	good := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(good, []byte(converted(t, "pair.xml")), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(bad, []byte(strings.Replace(converted(t, "pair.xml"), "ip: 10.20.0.50", "ip: 10.20.0.51", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		rc   int
		out  string
	}{
		{[]string{"--sense", fixtures + "pair.xml", "-c", good, "--no-live"}, 0, "RESULT   no differences (exit 0)"},
		{[]string{"--sense", fixtures + "pair.xml", "-c", bad, "--no-live"}, 1, "dhcp  reservation aa:bb:cc:00:00:01  sense: 10.20.0.50 printer | yml: 10.20.0.51 printer"},
		{[]string{"-c", good, "--no-live"}, 2, ""},
		{[]string{"--sense", fixtures + "missing.xml", "-c", good, "--no-live"}, 2, ""},
	} {
		var out, errb bytes.Buffer
		if rc := cli(tc.args, &out, &errb); rc != tc.rc || !strings.Contains(out.String(), tc.out) {
			t.Errorf("%v: rc %d, want %d; out:\n%s\nerr: %s", tc.args, rc, tc.rc, out.String(), errb.String())
		}
	}
}
