// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CFG-62 (Q-CFG-12): the whole dhcp of every zone lives in dmzd.yml under zones.<zone>; a node.yml copy is still read, dmzd.yml wins with a warning.

const zonesOneFile = `schema_version: 2
hostname: fw-a
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  address: 203.0.113.2/29
lan:
  - name: lan
    match: {mac: "aa:bb:cc:dd:ee:02"}
    address: 10.20.0.2/24
    domain: home.arpa
    dhcp:          # the pool both nodes serve
      range: [10.20.0.100, 10.20.0.199]
      reservations:
        - {name: printer, mac: "aa:bb:cc:00:00:01", ip: 10.20.0.10}
  - name: iot
    link: lan1
    address: 10.30.0.2/24
firewall:
  lan_to_wan: allow
`

func TestSplit_RCFG62_DhcpGoesToZonesInDmzdYml(t *testing.T) {
	node, shared, err := Split([]byte(zonesOneFile))
	if err != nil {
		t.Fatal(err)
	}
	n, s := string(node), string(shared)
	for _, w := range []string{"dhcp:", "reservations:", "printer"} {
		if strings.Contains(n, w) {
			t.Errorf("node.yml must not hold %q (R-CFG-62):\n%s", w, n)
		}
	}
	for _, w := range []string{"zones:", "lan:", "dhcp:", "# the pool both nodes serve", "printer", "10.20.0.100"} {
		if !strings.Contains(s, w) {
			t.Errorf("dmzd.yml lacks %q:\n%s", w, s)
		}
	}
	if strings.Contains(s, "iot:") {
		t.Errorf("a zone without dhcp gets no zones entry:\n%s", s)
	}
	for _, w := range []string{"address: 10.20.0.2/24", "name: iot"} { // the attachment stays (Q-CFG-20, R-CFG-67)
		if !strings.Contains(n, w) {
			t.Errorf("node.yml lacks %q:\n%s", w, n)
		}
	}
	if strings.Contains(n, "domain:") || !strings.Contains(s, "domain: home.arpa") { // the zone's settings move (R-CFG-67)
		t.Errorf("domain belongs in dmzd.yml's zones:\n%s\n---\n%s", n, s)
	}
}

func TestRoundTrip_RCFG62_SplitThenMergeKeepsDhcpInItsZone(t *testing.T) {
	node, shared, err := Split([]byte(zonesOneFile))
	if err != nil {
		t.Fatal(err)
	}
	merged, warns, err := MergeWarn(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Errorf("no warning expected: %v", warns)
	}
	a, err1 := Parse([]byte(zonesOneFile))
	b, err2 := Parse(merged)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if Canonical(a) != Canonical(b) {
		t.Errorf("Merge(Split(doc)) differs from doc:\n%s", merged)
	}
}

func TestMerge_RCFG62_ZonesRules(t *testing.T) {
	node := "schema_version: 2\nlan:\n  - name: lan\n    address: 10.20.0.2/24\n    dhcp: {range: [10.20.0.50, 10.20.0.60]}\n  - name: iot\n    link: lan1\n    address: 10.30.0.2/24\n"
	single := "schema_version: 2\nlan:\n  address: 10.20.0.2/24\n"
	for _, tc := range []struct {
		name, node, shared string
		wantIn, wantErr    string
		wantWarn           bool
	}{
		{"node.yml copy only: read as it is", node, "schema_version: 2\n", "10.20.0.50", "", false},
		{"both: dmzd.yml wins, with a warning", node, "schema_version: 2\nzones:\n  lan:\n    dhcp: {range: [10.20.0.100, 10.20.0.199]}\n", "10.20.0.100", "", true},
		{"a zone found by its name when it has a link", node, "schema_version: 2\nzones:\n  iot:\n    dhcp: {range: [10.30.0.100, 10.30.0.150]}\n", "10.30.0.100", "", false},
		{"the mapping form is zone lan0", single, "schema_version: 2\nzones:\n  lan0:\n    dhcp: {range: [10.20.0.100, 10.20.0.199]}\n", "10.20.0.100", "", false},
		{"a zone not attached on a single box: a warning (Q-CFG-20)", node, "schema_version: 2\nzones:\n  guest:\n    dhcp: {}\n", "10.20.0.50", "", true},
		{"a zone not attached on an HA node: refused (Q-CFG-20)", node + "ha:\n  enabled: true\n", "schema_version: 2\nzones:\n  guest:\n    dhcp: {}\n", "", "zone guest is defined in zones but this node has no lan entry named guest", false},
		{"the zone's settings fold in (R-CFG-67)", node, "schema_version: 2\nzones:\n  lan:\n    domain: x.arpa\n    remote_networks: [10.99.0.0/16]\n", "10.99.0.0/16", "", false},
		{"an attachment key in zones: refused", node, "schema_version: 2\nzones:\n  lan:\n    address: 10.20.0.9/24\n", "", "zones.lan.address: not a zone setting", false},
		{"ipv6.address in zones: refused", node, "schema_version: 2\nzones:\n  lan:\n    ipv6: {address: \"2001:db8::1/64\"}\n", "", "only ra belongs to the zone", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, warns, err := MergeWarn([]byte(tc.node), []byte(tc.shared))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), tc.wantIn) {
				t.Errorf("merged lacks %q:\n%s", tc.wantIn, out)
			}
			if strings.Contains(string(out), "zones:") {
				t.Errorf("the merged document carries no zones key:\n%s", out)
			}
			if got := len(warns) > 0; got != tc.wantWarn {
				t.Errorf("warnings %v, want any=%v", warns, tc.wantWarn)
			}
			if tc.wantWarn && strings.Contains(tc.name, "dmzd.yml wins") && !(strings.Contains(warns[0], "lan") && strings.Contains(warns[0], NodeFile) && strings.Contains(warns[0], MainFile)) {
				t.Errorf("the warning names the zone and both files: %q", warns[0])
			}
		})
	}
}

func TestWriteFile_RCFG62_MovesTheNodeCopyWithoutTheNodePermission(t *testing.T) {
	dir := t.TempDir()
	node, shared, err := Split([]byte(zonesOneFile))
	if err != nil {
		t.Fatal(err)
	}
	// a box split before R-CFG-62: dhcp still in node.yml
	oldNode := strings.Replace(string(node), "    address: 10.20.0.2/24\n", "    address: 10.20.0.2/24\n    dhcp: {range: [10.20.0.100, 10.20.0.199]}\n", 1)
	oldShared := strings.Replace(string(shared), "zones:", "old_zones_removed:", 1)
	oldShared = oldShared[:strings.Index(oldShared, "old_zones_removed:")]
	np, mp := filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	if err := os.WriteFile(np, []byte(oldNode), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, []byte(oldShared), 0o640); err != nil {
		t.Fatal(err)
	}
	doc, warns, err := ReadFileWarn(mp)
	if err != nil || len(warns) != 0 {
		t.Fatalf("the node.yml copy is read: err %v warns %v", err, warns)
	}
	if err := WriteFile(mp, doc, 0o640, WriteOpts{}); err != nil { // an apply: no node permission
		t.Fatalf("moving dhcp needs no node permission (R-CFG-62): %v", err)
	}
	nb, _ := os.ReadFile(np)
	mb, _ := os.ReadFile(mp)
	if strings.Contains(string(nb), "dhcp") {
		t.Errorf("node.yml still holds dhcp:\n%s", nb)
	}
	if !strings.Contains(string(mb), "zones:") || !strings.Contains(string(mb), "10.20.0.100") {
		t.Errorf("dmzd.yml lacks the moved dhcp:\n%s", mb)
	}
}
