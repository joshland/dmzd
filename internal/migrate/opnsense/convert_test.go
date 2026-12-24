// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var testMACs = map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ha0": "02:00:00:00:00:03"}

// convertFile converts a file; drop lists regular expressions whose matches are removed from the XML first (a variant of the fixture).
func convertFile(t *testing.T, path string, opt Options, drop ...string) *Result {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range drop {
		b = regexp.MustCompile(`(?s)`+d).ReplaceAll(b, nil)
	}
	res, err := Convert(b, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const (
	dropHA    = `<virtualip>.*?</virtualip>|<hasync>.*?</hasync>`
	dropGuest = `<opt1>.*?</opt1>|<vlan><if>ix0</if><tag>20</tag>.*?</vlan>`
)

func TestConvert_RMIG1_PairValidates(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Source: "pair.xml"}, dropGuest)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("gateway.yml should validate, got %v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{
		"hostname: fw-a", "- name: ix0\n  kind: ethernet", "kind: vlan", "parent: ix0", "id: 10", // links
		"  link: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1", // the WAN: gateway looked up by name, no name with link
		"- 9.9.9.9", // IPv4 resolver only
		"range: 10.20.0.100 - 10.20.0.199", "mac: aa:bb:cc:00:00:01",
		"role: primary", "vrid: 11", "wan: 203.0.113.3/29", "lan: 10.20.0.1/24",
		"lan_to_wan: allow",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	// Q-NET-12: the loopback is a dummy interface, never a zone
	if !strings.Contains(res.YAML, "interfaces:\n- name: lo1\n  kind: dummy\n") || strings.Count(res.YAML, "10.99.0.1") != 1 {
		t.Errorf("the loopback is not one dummy interface, or became a zone too\n%s", res.YAML)
	}
}

func TestConvert_ZonesFromDescriptionsAndSeveralLANs(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropHA)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("%v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"name: lan0", "name: guest-net", "link: guest-net", "to_local:\n  - ssh\n  - dhcp\n"} /* Q-MIG-6 A */ {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("lacks %q\n%s", want, res.YAML)
		}
	}
}

func TestConvert_RMIG2_NoSecretIsCopied(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropGuest)
	all := res.YAML + res.Report.Markdown()
	for _, s := range []string{"SECRET-CARP", "SECRET-SYNC", "PRIVATE-KEY-MATERIAL"} {
		if strings.Contains(all, s) {
			t.Errorf("secret %q leaked into the output", s)
		}
	}
}

func TestConvert_RMIG3_MissingMACIsAPlaceholderThatFailsValidation(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: map[string]string{"ix1": "02:00:00:00:00:02"}}, dropGuest)
	if !strings.Contains(res.YAML, MACPlaceholder("ix0")) || !strings.Contains(res.YAML, MACPlaceholder("ha0")) {
		t.Errorf("placeholders missing\n%s", res.YAML)
	}
	if len(res.Report.Errors) == 0 {
		t.Error("a file with placeholder MACs must not validate")
	}
	if res.Report.Count(Review) == 0 || !strings.Contains(res.Report.Markdown(), "--nic <NIC>=<role>") {
		t.Error("the report must say how to supply the MAC")
	}
}

func TestConvert_RMIG6_PortForwards(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropGuest)
	y := res.YAML
	// the alias pair 80, 443 to a one-host alias: two forwards; tcp/udp 2222 to 22: two more with to_port
	for _, want := range []string{"port: 80\n    to: 10.20.0.70", "port: 443\n    to: 10.20.0.70", "port: 2222\n    to: 10.20.0.60\n    to_port: 22"} {
		if !strings.Contains(y, want) {
			t.Errorf("lacks %q\n%s", want, y)
		}
	}
	if strings.Count(y, "port: 2222") != 2 {
		t.Errorf("tcp/udp must give two forwards\n%s", y)
	}
	md := res.Report.Markdown()
	for _, want := range []string{`"routed away": the target 10.88.0.5 is not on a directly attached LAN`, `"restricted": negated source`} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q\n%s", want, md)
		}
	}
	if strings.Contains(y, "8080") || strings.Contains(y, "9000") {
		t.Errorf("an unmappable forward was written\n%s", y)
	}
	// R-FW-59: the WAN filter rule is now a rule in its place, not a report line
	if !strings.Contains(y, "interface: wan0\n    action: block\n    proto: tcp\n    comment: odd") || !strings.Contains(md, "2 rule(s) migrated in their order") /* and the LAN's pass any to self, Q-MIG-6 */ {
		t.Errorf("the WAN filter rule is not migrated\n%s\n%s", y, md)
	}
}

func TestConvert_DNSOverridesMergeAndRefuseBadNames(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropGuest)
	if !strings.Contains(res.YAML, "name: nas.lab.example\n      address:\n      - 10.20.0.80\n      - 10.20.0.81") {
		t.Errorf("duplicate names must merge into one entry\n%s", res.YAML)
	}
	if strings.Contains(res.YAML, "bad_name") || !strings.Contains(res.Report.Markdown(), "bad_name.lab.example") {
		t.Error("an invalid DNS name must be reported, not written")
	}
}

func TestConvert_RMIG8_NodeOverridesRole(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Node: "b"}, dropGuest)
	if !strings.Contains(res.YAML, "role: secondary") || !strings.Contains(res.YAML, "address: 192.168.255.2/30") {
		t.Errorf("--node b did not give the secondary\n%s", res.YAML)
	}
}

func TestConvert_NotAnOPNsenseFile(t *testing.T) {
	for _, in := range []string{"", "<html></html>", "not xml at all <"} {
		if _, err := Convert([]byte(in), Options{}); err == nil {
			t.Errorf("%q should be refused", in)
		}
	}
}

// The two real exports live in samples/ (never committed: they hold keys). The test runs where they exist and checks that every run ends in a file
// that validates once the MACs are given, apart from the HE broker login that no export holds.
func TestConvert_RealExports(t *testing.T) {
	files, _ := filepath.Glob("../../../samples/opnsense-*/*.xml")
	if len(files) == 0 {
		t.Skip("no samples/ in this checkout")
	}
	macs := map[string]string{}
	for i, d := range []string{"vtnet0", "vtnet1", "ix0", "ix1", "ha0"} {
		macs[d] = "02:00:00:00:00:0" + string(rune('1'+i))
	}
	for _, f := range files {
		res := convertFile(t, f, Options{MACs: macs, Source: filepath.Base(f)})
		for _, e := range res.Report.Errors {
			if !strings.Contains(e, "tunnel.update") {
				t.Errorf("%s: %s", filepath.Base(f), e)
			}
		}
		for _, s := range []string{"<password>", "<privkey>", "<prv>"} {
			if strings.Contains(res.YAML, s) {
				t.Errorf("%s: %s leaked", f, s)
			}
		}
	}
}
