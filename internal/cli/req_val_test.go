// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
)

func valDoc(t *testing.T, name string) *config.Map {
	t.Helper()
	d, err := config.Load(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return d.(*config.Map)
}

func valSub(doc *config.Map, path ...string) *config.Map {
	var cur any = doc
	for _, k := range path {
		switch d := cur.(type) {
		case *config.Map:
			cur, _ = d.Get(k)
		case []any:
			cur = d[int(k[0]-'0')]
		}
	}
	return cur.(*config.Map)
}

// valMulti edits gateway-multi-lan.yml: each flag turns on one condition of R-VAL-13.
type valMulti struct {
	noZoneRules bool // firewall.zones: []
	guestDNS    bool // guest dns on (its to_local lacks dns)
	guestNoDHCP bool // guest to_local [icmp]
	officeNoKea bool // office dhcp off and register_leases on
	wanSSH      bool
}

func (v valMulti) doc(t *testing.T) *config.Map {
	doc := valDoc(t, "gateway-multi-lan.yml")
	if v.noZoneRules {
		valSub(doc, "firewall").Set("zones", []any{})
	}
	if v.guestDNS {
		valSub(doc, "lan", "1", "dns").Set("enabled", true)
	}
	if v.guestNoDHCP {
		valSub(doc, "lan", "1").Set("to_local", []any{"icmp"})
	}
	if v.officeNoKea {
		valSub(doc, "lan", "0", "dhcp").Set("enabled", false)
		valSub(doc, "lan", "0", "dns").Set("register_leases", true)
	}
	if v.wanSSH {
		valSub(doc, "firewall").Set("wan_to_local", []any{"icmp", "ssh"})
	}
	return doc
}

const (
	wNoRule = "zone '%s' has no firewall.zones rule: it is deny to and from every other zone (firewall.between_zones)"
	wDHCP   = "zone 'guest': dhcp is enabled but 'dhcp' is not in its to_local services, so Kea does not answer there"
	wReg    = "zone 'office': register_leases is on but Kea does not answer there (dhcp disabled or not in to_local): no names to register"
	wDNS    = "zone 'guest': dns is enabled but 'dns' is not in its to_local services, so its clients cannot reach the resolver (they would be handed its address by DHCP)"
	wSSH    = "firewall.wan_to_local has ssh: reachable from the internet; new connections are rate limited per source, but nothing here hardens sshd (key-only login is yours to set)"
	wHA     = "ha: the HA link ha0 must be a direct cable or a VLAN used by nothing else; the peer is trusted for vrrp, conntrackd, the Kea HA API and ssh only"
)

func wNo(z string) string { return strings.Replace(wNoRule, "%s", z, 1) }

// TestWarnings_RVAL13: the warnings of a valid config, their texts and their order (expected lists are the formula's advice.warnings).
// R-VAL-13
func TestWarnings_RVAL13(t *testing.T) {
	cases := []struct {
		name string
		v    valMulti
		want []string
	}{
		{"shipped multi-lan has none", valMulti{}, nil},
		{"zones without rules", valMulti{noZoneRules: true}, []string{wNo("office"), wNo("guest")}},
		{"dns not in to_local, wan ssh", valMulti{guestDNS: true, wanSSH: true}, []string{wDNS, wSSH}},
		{"kea off, register_leases", valMulti{officeNoKea: true}, []string{wReg}},
		{"dhcp not in the effective to_local", valMulti{guestNoDHCP: true}, []string{wDHCP}},
		{"all rows in order", valMulti{noZoneRules: true, guestDNS: true, guestNoDHCP: true, officeNoKea: true, wanSSH: true},
			[]string{wNo("office"), wNo("guest"), wDHCP, wReg, wDNS, wSSH}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := model.Resolve(c.v.doc(t))
			if err != nil {
				t.Fatal(err)
			}
			if got := Warnings(m); !reflect.DeepEqual(got, c.want) {
				t.Errorf("warnings\n got %q\nwant %q", got, c.want)
			}
		})
	}
	// single zone rows: dhcp, dns and register_leases of the flat LAN zone, no "no rule" row without a second zone
	doc := valDoc(t, "gateway-standalone.yml")
	valSub(doc, "firewall").Set("lan_to_local", []any{"ssh", "icmp"})
	valSub(doc, "lan", "dns").Set("register_leases", true)
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"zone 'lan0': dhcp is enabled but 'dhcp' is not in its to_local services, so Kea does not answer there",
		"zone 'lan0': dns is enabled but 'dns' is not in its to_local services, so its clients cannot reach the resolver (they would be handed its address by DHCP)",
		"zone 'lan0': register_leases is on but Kea does not answer there (dhcp disabled or not in to_local): no names to register",
	}
	if got := Warnings(m); !reflect.DeepEqual(got, want) {
		t.Errorf("single zone: %q", got)
	}
	// HA rows
	ha := valDoc(t, "gateway-ha-shared-wan.yml")
	valSub(ha, "ha", "wan").Set("underlay_address", "198.51.100.2/24")
	m, err = model.Resolve(ha)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{wHA, "ha.wan.underlay_address 198.51.100.2/24 puts an address on the physical WAN NIC wan0p: that is a second identity (MAC and IP) towards the ISP, which breaks the one-MAC rule of a shared WAN port; use it in a lab or for management only"}
	if got := Warnings(m); !reflect.DeepEqual(got, want) {
		t.Errorf("ha: %q", got)
	}
	// relay subnets on an HA pair (Q-DHCP-4): the relay must name the nodes, not the VIP; no such warning without HA or without relay subnets
	rel := valDoc(t, "gateway-ha-shared-wan.yml")
	valSub(rel, "lan", "dhcp").Set("relay_subnets", []any{func() *config.Map {
		e := config.NewMap()
		e.Set("subnet", "10.200.1.0/24")
		e.Set("range", "10.200.1.10 - 10.200.1.250")
		e.Set("via", "10.20.0.9")
		return e
	}()})
	m, err = model.Resolve(rel)
	if err != nil {
		t.Fatal(err)
	}
	wRelay := "zone 'lan0': dhcp relay_subnets on an HA pair: point each relay at both nodes' own addresses, never at the VIP (Kea's raw sockets never see a packet sent to the VIP, R-DHCP-10)"
	if got := Warnings(m); len(got) != 2 || got[0] != wHA || got[1] != wRelay {
		t.Errorf("ha with relay_subnets: %q", got)
	}
	soloDoc, err := config.Load(filepath.Join("..", "render", "testdata", "relay-subnets", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	solo := soloDoc.(*config.Map)
	if m, err = model.Resolve(solo); err != nil {
		t.Fatal(err)
	}
	if got := Warnings(m); len(got) != 0 {
		t.Errorf("a standalone box with relay_subnets has no relay warning: %q", got)
	}
}

// TestValidateCommand_RVAL11: `dmzctl validate FILE` output and exit codes: unreadable and invalid YAML on stderr (exit 1), the problem list
// with its count, OK followed by the matrix and the warning lines on stdout (exit 0, warnings never change it).
// R-VAL-11
func TestValidateCommand_RVAL11(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	warned := write("warned.yml", testutil.Marshal(valMulti{noZoneRules: true, wanSSH: true}.doc(t)))
	badYAML := write("bad.yml", []byte("hostname: [unclosed\n"))
	invalid := write("invalid.yml", []byte("hostname: fw\nzz: 1\n"))
	missing := filepath.Join(dir, "missing.yml")

	t.Run("unreadable", func(t *testing.T) {
		c, out, errb, _ := testCtx()
		code := Execute(c, Root("dmzctl"), []string{"validate", missing})
		if code != 1 || out.Len() != 0 || errb.String() != "dmzctl: cannot read "+missing+": No such file or directory\n" {
			t.Errorf("code %d out %q err %q", code, out, errb)
		}
	})
	t.Run("invalid yaml", func(t *testing.T) {
		c, out, errb, _ := testCtx()
		code := Execute(c, Root("dmzctl"), []string{"validate", badYAML})
		if code != 1 || out.Len() != 0 || !strings.HasPrefix(errb.String(), "dmzctl: "+badYAML+": invalid YAML: ") || strings.Count(errb.String(), "\n") < 1 {
			t.Errorf("code %d out %q err %q", code, out, errb)
		}
	})
	t.Run("problem list", func(t *testing.T) {
		c, out, errb, _ := testCtx()
		code := Execute(c, Root("dmzctl"), []string{"validate", invalid})
		lines := strings.Split(strings.TrimSuffix(errb.String(), "\n"), "\n")
		if code != 1 || out.Len() != 0 || len(lines) < 2 || lines[0] != invalid+": "+strconv.Itoa(len(lines)-1)+" problem(s):" {
			t.Fatalf("code %d out %q err %q", code, out, errb)
		}
		for _, l := range lines[1:] {
			if !strings.HasPrefix(l, "  - ") {
				t.Errorf("line %q lacks the bullet", l)
			}
		}
		if !strings.Contains(errb.String(), "\n  - zz: unknown key\n") {
			t.Errorf("errors:\n%s", errb)
		}
	})
	t.Run("ok with matrix then warnings", func(t *testing.T) {
		c, out, errb, _ := testCtx()
		code := Execute(c, Root("dmzctl"), []string{"validate", warned})
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if code != 0 || errb.Len() != 0 {
			t.Fatalf("code %d err %q", code, errb)
		}
		if lines[0] != warned+": OK" || !strings.HasPrefix(lines[1], "zone matrix (who may start connections to whom;") {
			t.Fatalf("output:\n%s", out)
		}
		// the matrix lines come before every warning line, and the warnings are one `warning: <text>` line each, in R-VAL-13 order
		var warns []string
		last := -1
		for i, l := range lines {
			if strings.HasPrefix(l, "warning: ") {
				warns = append(warns, strings.TrimPrefix(l, "warning: "))
				last = i
			} else if last >= 0 {
				t.Errorf("non-warning line %q after a warning", l)
			}
		}
		if want := []string{wNo("office"), wNo("guest"), wSSH}; !reflect.DeepEqual(warns, want) {
			t.Errorf("warnings %q, want %q", warns, want)
		}
	})
	t.Run("ok without warnings", func(t *testing.T) {
		c, out, _, _ := testCtx()
		p := example(t, "gateway-standalone.yml")
		if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 || out.String() != p+": OK\n" {
			t.Errorf("code %d out %q", code, out)
		}
	})
}

// TestWarnings_RVAL454_DisabledAdminKeysWarn: admin.enabled: false beside other admin keys is valid but named in a warning, last in the list;
// enabled false alone, or no admin block, adds nothing (report-78).
func TestWarnings_RVAL454_DisabledAdminKeysWarn(t *testing.T) {
	base := func() []string {
		m, err := model.Resolve(valDoc(t, "gateway-standalone.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return Warnings(m)
	}()
	for _, tc := range []struct {
		name  string
		admin string
		want  string
	}{
		{"no admin block", "", ""},
		{"enabled false alone", "{enabled: false}", ""},
		{"enabled false with a peer", "{enabled: false, peer: {public_key: x}}",
			"admin.enabled is false: admin.peer are not used (no overlay, no peer sync, no key sync)"},
		{"enabled false with prefix and peer", "{prefix: 'fd5a:1c2d:3e4f::/64', enabled: false, peer: {public_key: x}}",
			"admin.enabled is false: admin.prefix, admin.peer are not used (no overlay, no peer sync, no key sync)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := valDoc(t, "gateway-standalone.yml")
			if tc.admin != "" {
				a, err := config.Parse([]byte(tc.admin))
				if err != nil {
					t.Fatal(err)
				}
				doc.Set("schema_version", int64(2))
				doc.Set("admin", a)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			want := append([]string(nil), base...)
			if tc.want != "" {
				want = append(want, tc.want)
			}
			if got := Warnings(m); !reflect.DeepEqual(got, want) {
				t.Errorf("warnings\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestWarnings_RLINK14_WanAdvertise: the validate/plan warnings carry the persistent LLDP-on-the-WAN warning (AL-LINK-1) while wan.lldp.advertise is true.
func TestWarnings_RLINK14_WanAdvertise(t *testing.T) {
	yes := true
	m := &model.Model{Wan: &model.Wan{Link: model.Link{Name: "wan0", LLDP: &model.LLDP{Advertise: &yes}}}}
	got := Warnings(m)
	if len(got) != 1 || !strings.Contains(got[0], "AL-LINK-1") || !strings.Contains(got[0], "wan0") {
		t.Errorf("%v", got)
	}
	m.Wan.LLDP = nil
	if got := Warnings(m); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
