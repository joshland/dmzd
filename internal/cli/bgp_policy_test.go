// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bgpPolicyDoc is the standalone example (LAN 10.10.0.0/24) with a bound on lan0 and the given neighbors.
func bgpPolicyDoc(t *testing.T, bound, neighbors string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if bound != "" {
		s = strings.Replace(s, "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  remote_networks: "+bound+"\n", 1)
	}
	return s + "\nschema_version: 2\nrouting:\n  router_id: 10.10.0.1\n  prefix_sets:\n    branch-lans: [10.20.0.0/16, 10.21.0.0/16]\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n" + neighbors
}

// R-RTG-16, R-RTG-15: `dmzctl validate` prints, per neighbor, the effective accepted, refused and announced sets, the limit and the re-export, in the shape of the design (3.3); a
// neighbor that nothing narrows gets the warning of Q-RTG-7.
func TestValidateCommand_RRTG16_PrintsEffectiveSets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gw.yml")
	doc := bgpPolicyDoc(t, "{allow: [10.20.0.0/14], deny: [10.23.0.0/16], learn: bgp}",
		"      - {name: core0, address: 10.10.0.2, asn: 64513, accept: [branch-lans], announce: connected}\n"+
			"      - {name: zone, address: 10.10.0.3, asn: 64514, announce: [learned]}\n")
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	c, out, errb, _ := testCtx()
	if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 {
		t.Fatalf("code %d\n%s%s", code, out, errb)
	}
	got := out.String()
	for _, want := range []string{
		"bgp neighbor core0 (AS 64513, 10.10.0.2 on lan0)",
		"  accepts   10.20.0.0/16, 10.21.0.0/16 or longer   (accept: branch-lans)",
		"  refuses   0.0.0.0/0, martians, 10.10.0.0/24 (this box), 203.0.113.0/29 (this box), 10.23.0.0/16 (deny of zone lan0)",
		"  limit     1000 prefixes, then the session restarts",
		"  announces connected",
		"  re-export none",
		"bgp neighbor zone (AS 64514, 10.10.0.3 on lan0)",
		"  accepts   10.20.0.0/14 or longer   (the remote_networks of zone lan0)", // the zone's bound is the default
		"  announces learned",
		"  re-export routes learned from core0",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("validate does not print %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "warning: neighbor") {
		t.Errorf("both neighbors are bound; no warning expected:\n%s", got)
	}

	// zero configuration: nothing narrows the guards, so it is permissive and says so (Q-RTG-7)
	if err := os.WriteFile(p, []byte(bgpPolicyDoc(t, "", "      - {name: open, address: 10.10.0.2, asn: 64513, redistribute: [connected]}\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	c, out, _, _ = testCtx()
	if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	for _, want := range []string{"  accepts   any prefix the guards allow", "warning: neighbor open accepts any prefix the guards allow"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("zero-config validate lacks %q:\n%s", want, out)
		}
	}
}

// R-BGP-15: for a VPN site peer validate prints the accepted set (remote_prefixes minus the guards) and the announced set.
func TestValidateCommand_RBGP15_PrintsSitePeers(t *testing.T) {
	c, out, errb, _ := testCtx()
	p := filepath.Join("..", "..", "reference", "examples", "gateway-ha-vpn.yml")
	if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 {
		t.Fatalf("code %d\n%s%s", code, out, errb)
	}
	got := out.String()
	for _, want := range []string{
		"bgp site branch1 (AS 65010,",
		"  accepts   192.168.50.0/24 or longer   (remote_prefixes, minus what is refused)",
		"  announces 10.10.0.0/24, 10.10.1.0/24   (the LAN networks)",
		"  limit     1000 prefixes, then the session restarts",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("validate does not print %q:\n%s", want, got)
		}
	}
}

// Q-RTG-8 (field unit, 2.1.87): three neighbors that accept "private space" on a zone bound to two /24s validate; each prints the narrowed set and one note saying what each
// wider entry came to, so the admin sees what is believed without keeping two lists in step.
func TestValidateCommand_QRTG8_WideAcceptIsNarrowedWithANote(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gw.yml")
	nb := ""
	for i, n := range []string{"r1", "r2", "r3"} {
		nb += "      - {name: " + n + ", address: 10.10.0." + string(rune('2'+i)) + ", asn: 6451" + string(rune('3'+i)) + ", accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]}\n"
	}
	if err := os.WriteFile(p, []byte(bgpPolicyDoc(t, "[10.12.1.0/24, 10.50.1.0/24]", nb)), 0o644); err != nil {
		t.Fatal(err)
	}
	c, out, errb, _ := testCtx()
	if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 {
		t.Fatalf("code %d (the wide accept must validate)\n%s%s", code, out, errb)
	}
	got := out.String() + errb.String()
	for _, want := range []string{
		"  accepts   10.12.1.0/24, 10.50.1.0/24 or longer   (accept: 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12)",
		"neighbor r1: accept narrowed to the remote_networks allow set of zone lan0: 192.168.0.0/16 -> nothing on this zone; 10.0.0.0/8 -> 10.12.1.0/24, 10.50.1.0/24; 172.16.0.0/12 -> nothing on this zone",
		"neighbor r3: accept narrowed",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("validate does not print %q:\n%s", want, got)
		}
	}
}
