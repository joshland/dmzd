// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"
)

const lanVLAN = "testdata/lanvlan.xml" // the field box dmzd-0: WAN vtnet0, LAN vtnet1 that carries the Kubernetes VLAN (vlan01)

var lanVLANMACs = map[string]string{"vtnet0": "02:00:00:00:00:01", "vtnet1": "02:00:00:00:00:02"}

// R-MIG-13 (Q-MIG-4, owner field test 2026-11-20: "instead of wan and lan, we ended up with wan and vtnet1"): the NIC a LAN with VLANs sits on is named by
// its role on the new host, not by the *Sense device; the VLAN that carries a zone is named by the zone; the device names stay in the report.
func TestConvert_RMIG13_RoleNamesForTheNICsTheZonesSitOn(t *testing.T) {
	res := convertFile(t, lanVLAN, Options{MACs: lanVLANMACs})
	if len(res.Report.Errors) > 0 {
		t.Fatalf("%v\n%s", res.Report.Errors, res.YAML)
	}
	y := res.YAML
	for _, want := range []string{"- name: lan0\n  kind: ethernet", "parent: lan0", "- name: kubernetes\n  kind: vlan"} {
		if !strings.Contains(y, want) {
			t.Errorf("lacks %q\n%s", want, y)
		}
	}
	for _, bad := range []string{"vtnet1\n", "parent: vtnet1", "name: vlan01"} {
		if strings.Contains(y, bad) {
			t.Errorf("the *Sense device name %q must not be a Linux name\n%s", bad, y)
		}
	}
	md := res.Report.Markdown()
	for _, want := range []string{"vtnet1", "`lan0`", "vlan01", "`kubernetes`"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report must say which device is now which name (%q):\n%s", want, md)
		}
	}
}

// A VLAN that carries no zone of its own is named after its parent.
func TestConvert_RMIG13_ABareVLANIsNamedAfterItsParent(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropHA)
	for _, want := range []string{"- name: ix0\n  kind: ethernet", "- name: wan0\n  kind: vlan\n  parent: ix0", "- name: guest-net\n  kind: vlan\n  parent: ix0"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("lacks %q\n%s", want, res.YAML)
		}
	}
}

// R-MIG-13: the admin's own name (step 2 of the page, Options.Names) wins, for a NIC and for a VLAN device; a bad name is refused in the report.
func TestConvert_RMIG13_ChosenNamesWin(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Names: map[string]string{"ix0": "uplink0", "ix0_vlan20": "guests"}}, dropHA)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("%v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"- name: uplink0\n  kind: ethernet", "parent: uplink0", "name: guests\n  kind: vlan"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("lacks %q\n%s", want, res.YAML)
		}
	}
	bad := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Names: map[string]string{"ix0": "not a name!"}}, dropHA)
	if !strings.Contains(bad.Report.Markdown(), "not a name!") || strings.Contains(bad.YAML, "not a name!") {
		t.Errorf("an invalid chosen name is reported and not written:\n%s", bad.Report.Markdown())
	}
}

// R-MIG-13: a name that two NICs would share falls back to the device name for the second, so the file stays valid.
func TestConvert_RMIG13_NoTwoNICsShareAName(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Names: map[string]string{"ix0": "dup", "ix1": "dup"}}, dropHA)
	if strings.Count(res.YAML, "name: dup\n") > 1 {
		t.Errorf("duplicate names written:\n%s", res.YAML)
	}
}

// R-MIG-14 (Q-WEB-5, owner 2026-11-20: "when we import the opnsense configs, we still need to be able to set the ha link - since this is a material change from the
// opnsense configuration"): an export with no CARP addresses still gets a valid `ha` section from the admin's answers, with the link on a VLAN of the LAN NIC.
func TestConvert_RMIG14_HAFromAnswersOnAVLAN(t *testing.T) {
	res := convertFile(t, lanVLAN, Options{MACs: lanVLANMACs, HA: &HAOptions{Role: "primary", WANVIP: "203.0.113.3/29", LANVIP: "10.20.0.254/24", ZoneVIPs: map[string]string{"kubernetes": "10.40.0.254/24"}, LinkVLAN: 99}})
	if len(res.Report.Errors) > 0 {
		t.Fatalf("%v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"ha:\n  enabled: true\n  role: primary", "- name: ha0\n  kind: vlan\n  parent: lan0\n  id: 99", "link: ha0", "kind: vlan\n    vlan: 99", "wan: 203.0.113.3/29", "lan: 10.20.0.254/24", "zones:\n      kubernetes:\n      - 10.40.0.254/24"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("lacks %q\n%s", want, res.YAML)
		}
	}
	if !strings.Contains(res.Report.Markdown(), "VLAN 99") {
		t.Errorf("the report must name the risk of a shared NIC:\n%s", res.Report.Markdown())
	}
}

func TestConvert_RMIG14_HAFromAnswersOnADedicatedNIC(t *testing.T) {
	macs := map[string]string{"vtnet0": "02:00:00:00:00:01", "vtnet1": "02:00:00:00:00:02"}
	res := convertFile(t, lanVLAN, Options{MACs: macs, HA: &HAOptions{Role: "secondary", WANVIP: "203.0.113.3/29", LANVIP: "10.20.0.254/24", ZoneVIPs: map[string]string{"kubernetes": "10.40.0.254/24"}, LinkMAC: "AA:BB:CC:00:00:09"}})
	if len(res.Report.Errors) > 0 {
		t.Fatalf("%v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"role: secondary", "mac: aa:bb:cc:00:00:09", "name: ha0", "address: 192.168.255.2/30", "peer: 192.168.255.1"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("lacks %q\n%s", want, res.YAML)
		}
	}
}

func TestConvert_RMIG14_NoAnswersNoHA(t *testing.T) {
	res := convertFile(t, lanVLAN, Options{MACs: lanVLANMACs})
	if strings.Contains(res.YAML, "\nha:") {
		t.Errorf("no HA without CARP addresses or answers:\n%s", res.YAML)
	}
}
