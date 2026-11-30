// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

const (
	cvHA   = "--ha-nic=aa:bb:cc:dd:ee:03"
	cvWANs = "--primary-wan=203.0.113.3/29"
)

var cvVIP = []string{"convert", "--shape=vip", cvHA, cvWANs, "--secondary-wan=203.0.113.4/29"}

func (e *env) readFile(name string) string {
	b, err := os.ReadFile(filepath.Join(e.root, name))
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *env) sub(old, new string) {
	b, _ := os.ReadFile(e.cfg)
	s := strings.Replace(string(b), old, new, 1)
	if s == string(b) {
		e.t.Fatalf("fixture lacks %q", old)
	}
	os.WriteFile(e.cfg, []byte(s), 0o644)
}

func (e *env) parse(name string) *config.Map {
	e.t.Helper()
	d, err := config.Parse([]byte(e.readFile(name)))
	if err != nil {
		e.t.Fatal(err)
	}
	return d.(*config.Map)
}

func dhcpStandalone(t *testing.T) *env {
	e := newEnv(t, "gateway-standalone.yml")
	e.sub("address: 203.0.113.2/29\n  gateway: 203.0.113.1\n", "address: dhcp\n")
	return e
}

// R-CLI-66: the vip shape from the standalone example: the old addresses become the shared ones, the pair validates and passes the zone cross-check.
func TestConvert_RCLI66_VIPHappyPath(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	live := e.readFile("gateway.yml")
	args := append(append([]string{}, cvVIP...), "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03")
	if rc := e.ctl(args...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if e.readFile("gateway.yml") != live {
		t.Fatal("the live file was changed")
	}
	for _, f := range []string{PrimaryFile, SecondaryFile} {
		if errs := validate.Validate(e.parse(f)); len(errs) > 0 {
			t.Errorf("%s: %v", f, errs)
		}
	}
	p, s := e.parse(PrimaryFile), e.parse(SecondaryFile)
	pha, sha := mp(p, "ha"), mp(s, "ha")
	if ms(pha, "role") != "primary" || ms(sha, "role") != "secondary" {
		t.Error("roles")
	}
	if ms(mp(pha, "vip"), "wan") != "203.0.113.2/29" || ms(mp(pha, "vip"), "lan") != "10.10.0.1/24" {
		t.Errorf("vip %v", mp(pha, "vip"))
	}
	if ms(mp(p, "wan"), "address") != "203.0.113.3/29" || ms(mp(s, "wan"), "address") != "203.0.113.4/29" {
		t.Error("own WAN addresses")
	}
	if ms(mp(p, "lan"), "address") != "10.10.0.2/24" || ms(mp(s, "lan"), "address") != "10.10.0.3/24" {
		t.Errorf("own LAN addresses %s %s", ms(mp(p, "lan"), "address"), ms(mp(s, "lan"), "address"))
	}
	if ms(pha, "peer") != "192.168.255.2" || ms(sha, "peer") != "192.168.255.1" || ms(s, "hostname") != "fw-a-b" {
		t.Error("peer or hostname")
	}
	if ms(mp(mp(s, "lan"), "match"), "mac") != "aa:bb:cc:dd:ff:02" || ms(mp(mp(s, "wan"), "match"), "mac") != "aa:bb:cc:dd:ff:01" {
		t.Error("secondary MACs")
	}
	// unrelated keys survive in meaning
	if !reflect.DeepEqual(mustGet(p, "firewall"), mustGet(e.parseSrc(), "firewall")) {
		t.Error("the firewall section changed")
	}
	for _, want := range []string{"dmzctl bootstrap --join", "docs/install/HA-CONVERT.md", "was not touched"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func (e *env) parseSrc() *config.Map {
	b, _ := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	d, _ := config.Parse(b)
	return d.(*config.Map)
}

func mustGet(m *config.Map, k string) any { v, _ := m.Get(k); return v }

// R-CLI-66: the shared shape on a DHCP WAN; the ha keys equal the webbs draft's for the same inputs (preempt, which the page does not write, apart).
func TestConvert_RCLI66_SharedHappyPathAndTheDraft(t *testing.T) {
	e := dhcpStandalone(t)
	if rc := e.ctl("convert", "--shape=shared", cvHA, "--witness=10.10.0.5", "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	p, s := e.parse(PrimaryFile), e.parse(SecondaryFile)
	for _, m := range []*config.Map{p, s} {
		if errs := validate.Validate(m); len(errs) > 0 {
			t.Fatalf("%v", errs)
		}
	}
	pha := mp(p, "ha")
	if _, has := mp(pha, "vip").Get("wan"); has {
		t.Error("a shared pair has no vip.wan")
	}
	if ms(mp(s, "ha"), "peer_lan") != "10.10.0.2" || ms(pha, "peer_lan") != "10.10.0.3" {
		t.Errorf("peer_lan %v %v", mustGet(pha, "peer_lan"), mustGet(mp(s, "ha"), "peer_lan"))
	}
	// the draft of the same inputs
	f := webbs.Form{Topology: webbs.SharedHA, Hostname: "fw-a", WANName: "wan0", WANMAC: "aa:bb:cc:dd:ee:01", WANAddress: "dhcp", LANName: "lan0", LANMAC: "aa:bb:cc:dd:ee:02",
		LANAddress: "10.10.0.2/24", Role: "primary", HAMAC: "aa:bb:cc:dd:ee:03", HAName: "ha0", HAAddr: "192.168.255.1/30", HAPeer: "192.168.255.2", VIPLAN: "10.10.0.1/24",
		VRID: 10, PeerLAN: "10.10.0.3", Witness: "10.10.0.5"}
	b, err := f.YAML()
	if err != nil {
		t.Fatal(err)
	}
	d, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	want := mp(d.(*config.Map), "ha")
	got := config.Clone(pha).(*config.Map)
	got = dropKeys(got, "preempt")
	if !reflect.DeepEqual(canon(got), canon(want)) {
		t.Errorf("ha block differs from the draft:\n got %v\nwant %v", canon(got), canon(want))
	}
}

// canon turns a config tree into plain maps and int64 numbers for comparison.
func canon(v any) any {
	switch t := v.(type) {
	case *config.Map:
		o := map[string]any{}
		for _, k := range t.Keys() {
			x, _ := t.Get(k)
			o[k.(string)] = canon(x)
		}
		return o
	case map[string]any:
		o := map[string]any{}
		for k, x := range t {
			o[k] = canon(x)
		}
		return o
	case int:
		return int64(t)
	}
	return v
}

// R-CLI-66: the VIP pair's ha block equals the draft's too.
func TestConvert_RCLI66_VIPHABlockEqualsTheDraft(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl(append(append([]string{}, cvVIP...), "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03")...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	f := webbs.Form{Topology: webbs.VIPHA, Hostname: "fw-a", WANName: "wan0", WANMAC: "aa:bb:cc:dd:ee:01", WANAddress: "203.0.113.3/29", WANGateway: "203.0.113.1", LANName: "lan0",
		LANMAC: "aa:bb:cc:dd:ee:02", LANAddress: "10.10.0.2/24", Role: "primary", HAMAC: "aa:bb:cc:dd:ee:03", HAName: "ha0", HAAddr: "192.168.255.1/30", HAPeer: "192.168.255.2",
		VIPWAN: "203.0.113.2/29", VIPLAN: "10.10.0.1/24", VRID: 10}
	b, _ := f.YAML()
	d, _ := config.Parse(b)
	want := mp(d.(*config.Map), "ha")
	if got := mp(e.parse(PrimaryFile), "ha"); !reflect.DeepEqual(canon(got), canon(want)) {
		t.Errorf("ha block differs from the draft:\n got %v\nwant %v", canon(got), canon(want))
	}
}

// R-CLI-66: unknown MACs are the migrator's placeholder; the file says so and does not validate; everything else was checked.
func TestConvert_RCLI66_PlaceholdersForUnknownMACs(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl(cvVIP...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	txt := e.readFile(SecondaryFile)
	for _, want := range []string{"FILL-IN-MAC-OF-wan0", "FILL-IN-MAC-OF-lan0", "FILL-IN-MAC-OF-ha0", "FILL IN the FILL-IN-MAC-OF"} {
		if !strings.Contains(txt, want) {
			t.Errorf("secondary lacks %q", want)
		}
	}
	if strings.Contains(e.readFile(PrimaryFile), "FILL-IN") {
		t.Error("the primary has a placeholder")
	}
	if errs := validate.Validate(e.parse(SecondaryFile)); len(errs) == 0 {
		t.Error("a file with placeholders must not validate")
	}
	if !strings.Contains(e.out.String(), "DOES NOT VALIDATE YET") || !strings.Contains(e.out.String(), "real validation waits") {
		t.Errorf("output: %s", e.out)
	}
}

// R-CLI-66: the HA link on a VLAN of the LAN NIC.
func TestConvert_RCLI66_HAVLAN(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("convert", "--shape=vip", "--ha-vlan=50", cvWANs, "--secondary-wan=203.0.113.4/29", "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	p := e.parse(PrimaryFile)
	if ms(mp(mp(p, "ha"), "interface"), "link") != "v50" {
		t.Errorf("interface %v", mustGet(mp(p, "ha"), "interface"))
	}
	if errs := validate.Validate(e.parse(SecondaryFile)); len(errs) > 0 {
		t.Errorf("%v", errs)
	}
}

// R-CLI-66: every refusal names its reason and writes nothing.
func TestConvert_RCLI66_Refusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*env)
		args  []string
		want  string
	}{
		{"no HA link", nil, []string{"convert", "--shape=vip", cvWANs, "--secondary-wan=203.0.113.4/29"}, "name the HA link"},
		{"NIC and VLAN together", nil, append(append([]string{}, cvVIP...), "--ha-vlan=50"), "give one"},
		{"static WAN on vip without addresses", nil, []string{"convert", "--shape=vip", cvHA}, "three WAN addresses"},
		{"static WAN on shared without --wan-dhcp", nil, []string{"convert", "--shape=shared", cvHA}, "--wan-dhcp"},
		{"DHCP WAN on vip", func(e *env) { e.sub("address: 203.0.113.2/29\n  gateway: 203.0.113.1\n", "address: dhcp\n") }, []string{"convert", "--shape=vip", cvHA}, "use --shape shared"},
		{"own address in the DHCP range", nil, append(append([]string{}, cvVIP...), "--primary-lan=10.10.0.150/24"), "inside the DHCP range"},
		{"own address is static elsewhere", nil, append(append([]string{}, cvVIP...), "--primary-lan=10.10.0.20/24"), "already used"},
		{"bird WAN", func(e *env) {
			e.sub("mode: gateway\n  address: 203.0.113.2/29", "mode: bird\n  address: 203.0.113.2/29")
		}, cvVIP, "bird"},
		{"several LAN zones with an HA VLAN", nil, []string{"convert", "--shape=vip", "--ha-vlan=40", cvWANs, "--secondary-wan=203.0.113.4/29"}, "--ha-vlan with several LAN zones"},
		{"IPv6 on a further zone", nil, cvVIP, "IPv6 on a zone after the first"},
		{"already HA", func(e *env) { e.sub("\nfirewall:\n", "\nha: {enabled: true}\nfirewall:\n") }, cvVIP, "already has HA"},
		{"flowtable", func(e *env) { e.sub("\nfirewall:\n", "\nperformance: {flowtable: true}\nfirewall:\n") }, cvVIP, "flowtable"},
		{"takeback delay under 30", nil, []string{"convert", "--shape=shared", cvHA, "--wan-dhcp", "--takeback-delay=10"}, "at least 30"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "gateway-standalone.yml")
			if tc.setup != nil {
				tc.setup(e)
			}
			if strings.HasPrefix(tc.name, "several LAN zones") || tc.name == "IPv6 on a further zone" {
				// a list-form lan is written whole
				b, _ := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
				x := ""
				if tc.name == "IPv6 on a further zone" {
					x = `, ipv6: {prefix: "fd00:30::/64"}`
				}
				s := regexp.MustCompile(`(?s)lan:\n.*?\nfirewall:`).ReplaceAllString(string(b), "lan:\n  - {match: {mac: \"aa:bb:cc:dd:ee:02\"}, name: lan0, address: 10.10.0.1/24, dhcp: {enabled: false}}\n  - {match: {mac: \"aa:bb:cc:dd:ee:09\"}, name: lanx, address: 10.30.0.1/24, dhcp: {enabled: false}"+x+"}\nfirewall:")
				os.WriteFile(e.cfg, []byte(s), 0o644)
			}
			if rc := e.ctl(tc.args...); rc == 0 {
				t.Fatalf("accepted:\n%s", e.out)
			}
			if !strings.Contains(e.err.String(), tc.want) {
				t.Errorf("stderr lacks %q:\n%s", tc.want, e.err)
			}
			for _, f := range []string{PrimaryFile, SecondaryFile} {
				if e.readFile(f) != "" {
					t.Errorf("%s was written", f)
				}
			}
		})
	}
}

// R-CLI-66: with no HA link named, the NICs of the machine are listed as a hint.
func TestConvert_RCLI66_NoHALinkListsTheNICs(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.write("sys/class/net/eth9/address", "aa:bb:cc:00:00:09\n")
	e.write("sys/class/net/eth9/device/x", "")
	e.write("sys/class/net/eth9/carrier", "1\n")
	e.write("sys/class/net/eth9/operstate", "up\n")
	if rc := e.ctl("convert", "--shape=vip"); rc == 0 || !strings.Contains(e.err.String(), "eth9") {
		t.Fatalf("rc %d %s", rc, e.err)
	}
}

// R-CLI-66: existing output files are not overwritten without --force; --out-dir picks the place.
func TestConvert_RCLI66_ExistingOutputNeedsForce(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.write(PrimaryFile, "keep\n")
	if rc := e.ctl(cvVIP...); rc == 0 || !strings.Contains(e.err.String(), "exists") || e.readFile(PrimaryFile) != "keep\n" || e.readFile(SecondaryFile) != "" {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if rc := e.ctl(append(append([]string{}, cvVIP...), "--force")...); rc != 0 || e.readFile(PrimaryFile) == "keep\n" {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	out := filepath.Join(e.root, "elsewhere")
	if rc := e.ctl(append(append([]string{}, cvVIP...), "--out-dir="+out)...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if _, err := os.Stat(filepath.Join(out, SecondaryFile)); err != nil {
		t.Error(err)
	}
}

// R-CLI-66: no secret is generated or printed; the ha block names only the paths.
func TestConvert_RCLI66_NoSecretAnywhere(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl(cvVIP...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	for _, f := range []string{PrimaryFile, SecondaryFile} {
		txt := e.readFile(f)
		if !strings.Contains(txt, "auth_pass_file: /etc/dmz/ha/vrrp.secret") || !strings.Contains(txt, "sync_key_file: /etc/dmz/ha/sync.key") {
			t.Errorf("%s lacks the secret file paths", f)
		}
		if strings.Contains(strings.ToLower(txt), "auth_pass:") || strings.Contains(txt, "BEGIN") {
			t.Errorf("%s holds a secret", f)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/dmz/ha")); err == nil {
		t.Error("a secret directory was created")
	}
}

// R-CLI-66: --no-preempt reaches the primary's file.
func TestConvert_RCLI66_NoPreempt(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl(append(append([]string{}, cvVIP...), "--no-preempt")...); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if v := mustGet(mp(e.parse(PrimaryFile), "ha"), "preempt"); v != false {
		t.Errorf("preempt %v", v)
	}
}

// R-CLI-66: a static WAN becomes DHCP on the shared shape only with --wan-dhcp, which is announced; the gateway key goes.
func TestConvert_RCLI66_WANDHCPSwitchesAStaticWAN(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("convert", "--shape=shared", cvHA, "--wan-dhcp"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	w := mp(e.parse(PrimaryFile), "wan")
	if ms(w, "address") != "dhcp" || mustGet(w, "gateway") != nil {
		t.Errorf("wan %v", w)
	}
	if !strings.Contains(e.out.String(), "note: --wan-dhcp: the WAN address changes") {
		t.Errorf("output %s", e.out)
	}
}

// fieldShaped is a migrated field box (R-CLI-66 gaps found on the x762 file, 2026-11-24): a DHCP WAN, the LAN NIC under `links:`, a second zone as a
// VLAN on it, the LAN with an IPv6 prefix and gateway address, a static route with an IPv6 next hop on the LAN, a DHCP range.
const fieldShaped = `schema_version: 2
hostname: fw0
links:
- {name: lan0, kind: ethernet, match: {mac: "aa:bb:cc:dd:ee:02"}}
- {name: kubernetes, kind: vlan, parent: lan0, id: 10}
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  name: wan0
  address: dhcp
lan:
- link: lan0
  address: 10.20.0.5/24
  dhcp: {enabled: true, range: 10.20.0.100 - 10.20.0.200}
  ipv6: {prefix: "2001:db8:100::/64", address: "2001:db8:100::1/64", ra: false}
- link: kubernetes
  address: 10.11.1.1/24
  dhcp: {enabled: false}
routes:
- {to: "2001:db8:200::/48", via: "2001:db8:100::a"}
firewall:
  lan_to_wan: allow
`

// R-CLI-66, R-HA-19, R-VAL-331, R-VAL-332: a LAN with IPv6 gets the shared ha.vip.lan6 (the old gateway address) and an own IPv6 address per node; a zone after
// the first keeps its old address as ha.vip.zones.<zone> and gets an own address per node; the LAN NIC under links: takes --secondary-lan-mac.
func TestConvert_RCLI66_IPv6LANAndFurtherZones(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if err := os.WriteFile(e.cfg, []byte(fieldShaped), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := e.ctl("convert", "--shape=shared", cvHA, "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	p, s := e.parse(PrimaryFile), e.parse(SecondaryFile)
	for name, m := range map[string]*config.Map{"primary": p, "secondary": s} {
		if errs := validate.Validate(m); len(errs) > 0 {
			t.Fatalf("%s: %v", name, errs)
		}
	}
	for _, tc := range []struct {
		doc                  *config.Map
		lan, lan6, kube, mac string
	}{
		{p, "10.20.0.6/24", "2001:db8:100::2/64", "10.11.1.2/24", "aa:bb:cc:dd:ee:02"},
		{s, "10.20.0.7/24", "2001:db8:100::3/64", "10.11.1.3/24", "aa:bb:cc:dd:ff:02"},
	} {
		z := lanZones(tc.doc)
		if ms(z[0], "address") != tc.lan || ms(mp(z[0], "ipv6"), "address") != tc.lan6 || ms(z[1], "address") != tc.kube {
			t.Errorf("own addresses: %v %v %v", mustGet(z[0], "address"), mustGet(mp(z[0], "ipv6"), "address"), mustGet(z[1], "address"))
		}
		vip := mp(mp(tc.doc, "ha"), "vip")
		if ms(vip, "lan") != "10.20.0.5/24" || ms(vip, "lan6") != "2001:db8:100::1/64" {
			t.Errorf("vip %v", canon(vip))
		}
		if zv, _ := mp(vip, "zones").Get("kubernetes"); !reflect.DeepEqual(canon(zv), []any{"10.11.1.1/24"}) {
			t.Errorf("vip.zones %v", canon(zv))
		}
		links, _ := tc.doc.Get("links")
		if mac := ms(mp(links.([]any)[0].(*config.Map), "match"), "mac"); mac != tc.mac {
			t.Errorf("the LAN NIC under links: %s, want %s", mac, tc.mac)
		}
	}
	if !strings.Contains(e.out.String(), "LAN IPv6: 2001:db8:100::1/64 becomes the shared gateway (ha.vip.lan6)") ||
		!strings.Contains(e.out.String(), "zone kubernetes: 10.11.1.1/24 becomes its shared address (ha.vip.zones.kubernetes)") {
		t.Errorf("notes:\n%s", e.out)
	}
}

// R-CLI-82 (field, 2026-11-26): api.listen on the LAN address, which becomes the shared VIP, moves to each node's own LAN address with its port, the
// pair validates (R-API-8 refuses a VIP), and a note says where each node's API is now.
func TestConvert_RCLI82_APIListenMovesToTheOwnAddress(t *testing.T) {
	e := dhcpStandalone(t)
	e.sub("hostname: fw-a\n", "schema_version: 2\nhostname: fw-a\napi: {listen: '10.10.0.1:8443'}\n")
	if rc := e.ctl("convert", "--shape=shared", cvHA, "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	p, s := e.parse(PrimaryFile), e.parse(SecondaryFile)
	for _, m := range []*config.Map{p, s} {
		if errs := validate.Validate(m); len(errs) > 0 {
			t.Fatalf("%v", errs)
		}
	}
	if ms(mp(p, "api"), "listen") != "10.10.0.2:8443" || ms(mp(s, "api"), "listen") != "10.10.0.3:8443" {
		t.Errorf("api.listen: primary %q, secondary %q", ms(mp(p, "api"), "listen"), ms(mp(s, "api"), "listen"))
	}
	if !strings.Contains(e.out.String(), "api.listen: 10.10.0.1:8443 becomes a shared address") || !strings.Contains(e.out.String(), "the primary's API is now 10.10.0.2:8443, the secondary's 10.10.0.3:8443") {
		t.Errorf("note:\n%s", e.out)
	}
}

// R-CLI-83 (report-76): a BGP router id (routing.router_id, and bird.router_id, which must equal it) or a neighbor's `source` on an address that
// becomes shared moves to each node's own address in the same zone, the pair validates, and a note says where each now is. Anything else stays.
func TestConvert_RCLI83_RouterIDAndSourceMoveToTheOwnAddress(t *testing.T) {
	bgp := func(rid, src string) string {
		s := "routing:\n"
		if rid != "" {
			s += "  router_id: " + rid + "\n"
		}
		s += "  bgp:\n    enabled: true\n    asn: 65001\n    neighbors:\n      - {name: core, address: 10.10.0.9, asn: 65100"
		if src != "" {
			s += ", source: " + src
		}
		return s + "}\n"
	}
	// a bird: block is valid only with something that uses it: a site-to-site peer routed by bird
	birdPeer := "vpn:\n  s2s:\n    transit: 10.98.255.0/30\n    tunnels:\n      - name: branch1\n        listen_port: 51821\n        address: 172.31.1.1/30\n" +
		"        peers:\n          - {name: branch1, ip: 172.31.1.2, public_key: \"+QaGoZrRW1Vvfp45Aejx6bVGxr040UOwzrwnGCTgcAE=\", endpoint: branch.example.net:51821, " +
		"remote_prefixes: [192.168.50.0/24], routing: bird, bgp_asn: 65010}\n"
	shared := []string{"convert", "--shape=shared", cvHA, "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03"}
	vip := append(append([]string{}, cvVIP...), "--secondary-wan-mac=aa:bb:cc:dd:ff:01", "--secondary-lan-mac=aa:bb:cc:dd:ff:02", "--secondary-ha-mac=aa:bb:cc:dd:ff:03")
	tests := []struct {
		name     string
		static   bool // the standalone example's static WAN (the vip shape), else a DHCP WAN (the shared shape)
		add      string
		args     []string
		rid      [2]string // routing.router_id of the primary and the secondary
		birdRID  [2]string // bird.router_id, "" when there is no bird block
		source   [2]string // the neighbor's source
		notes    []string
		notNotes []string
	}{
		{"router id and source on the LAN address", false, bgp("10.10.0.1", "10.10.0.1"), shared,
			[2]string{"10.10.0.2", "10.10.0.3"}, [2]string{}, [2]string{"10.10.0.2", "10.10.0.3"},
			[]string{"routing.router_id: 10.10.0.1 becomes a shared address", "the primary's is now 10.10.0.2, the secondary's 10.10.0.3",
				"routing.bgp.neighbors[0].source (core): 10.10.0.1 becomes a shared address"}, nil},
		{"a source given as a zone name stays (it is the zone's own address on each node)", false, bgp("10.10.0.1", "lan0"), shared,
			[2]string{"10.10.0.2", "10.10.0.3"}, [2]string{}, [2]string{"lan0", "lan0"}, []string{"routing.router_id: 10.10.0.1"}, []string{".source"}},
		{"no router id and no source: nothing to move (the default router id is the own LAN address)", false, bgp("", ""), shared,
			[2]string{}, [2]string{}, [2]string{}, nil, []string{"router_id:", ".source"}},
		{"a router id on another address stays", false, bgp("192.0.2.1", ""), shared,
			[2]string{"192.0.2.1", "192.0.2.1"}, [2]string{}, [2]string{}, nil, []string{"router_id:"}},
		{"bird.router_id moves with routing.router_id", false, "bird: {router_id: 10.10.0.1, config_file: /etc/bird/own.conf, local_asn: 65001}\n" + birdPeer + bgp("10.10.0.1", ""), shared,
			[2]string{"10.10.0.2", "10.10.0.3"}, [2]string{"10.10.0.2", "10.10.0.3"}, [2]string{},
			[]string{"bird.router_id: 10.10.0.1 becomes a shared address", "change it in /etc/bird/own.conf too"}, nil},
		{"the static WAN address of a vip pair is shared too", true, bgp("203.0.113.2", "203.0.113.2"), vip,
			[2]string{"203.0.113.3", "203.0.113.4"}, [2]string{}, [2]string{"203.0.113.3", "203.0.113.4"},
			[]string{"routing.router_id: 203.0.113.2 becomes a shared address"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var e *env
			if tc.static {
				e = newEnv(t, "gateway-standalone.yml")
			} else {
				e = dhcpStandalone(t)
			}
			e.sub("hostname: fw-a\n", "schema_version: 2\nhostname: fw-a\n"+tc.add)
			if rc := e.ctl(tc.args...); rc != 0 {
				t.Fatalf("rc %d %s", rc, e.err)
			}
			docs := []*config.Map{e.parse(PrimaryFile), e.parse(SecondaryFile)}
			for i, m := range docs {
				if errs := validate.Validate(m); len(errs) > 0 {
					t.Fatalf("%v", errs)
				}
				rt := mp(m, "routing")
				if got := ms(rt, "router_id"); got != tc.rid[i] {
					t.Errorf("node %d routing.router_id %q, want %q", i, got, tc.rid[i])
				}
				if got := ms(mp(m, "bird"), "router_id"); got != tc.birdRID[i] {
					t.Errorf("node %d bird.router_id %q, want %q", i, got, tc.birdRID[i])
				}
				nb, _ := mp(rt, "bgp").Get("neighbors")
				if got := ms(nb.([]any)[0].(*config.Map), "source"); got != tc.source[i] {
					t.Errorf("node %d source %q, want %q", i, got, tc.source[i])
				}
			}
			for _, n := range tc.notes {
				if !strings.Contains(e.out.String(), n) {
					t.Errorf("no note %q:\n%s", n, e.out)
				}
			}
			for _, n := range tc.notNotes {
				if strings.Contains(e.out.String(), n) {
					t.Errorf("a note %q:\n%s", n, e.out)
				}
			}
		})
	}
}
