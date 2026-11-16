// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func bgpResult(t *testing.T) *Result {
	t.Helper()
	return convertFile(t, "testdata/bgp.xml", Options{MACs: testMACs, Source: "bgp.xml"})
}

func reportText(r *Result) string { return r.Report.Markdown() }

// R-RTG-9: the enabled neighbors, the local AS, the route maps as filters, the peer group's defaults, the redistribution and the zone of the update source.
func TestMigrate_RRTG9_MapsWhatItCovers(t *testing.T) {
	res := bgpResult(t)
	for _, want := range []string{
		"routing:", "  bgp:", "    asn: 64512", "name: core0", "address: 10.20.0.10", "asn: 64513", "source: lan", "next_hop_self: true", "default_originate: true",
		"import: rm-rm_in", "export: rm-rm_out",
		"name: core1", "address: 10.20.0.11", // the peer group gives core1 next hop self and the outbound route map
		"name: rm-rm_in", "match: 10.200.0.0/16", "le: 24", "local_pref: 200", "match: 10.201.0.0/24",
		"name: rm-rm_out", "match: 10.20.0.0/24", "med: 50",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q", want)
		}
	}
	if strings.Contains(res.YAML, "retired") || strings.Contains(res.YAML, "10.20.0.12") {
		t.Error("a disabled neighbor was migrated")
	}
	// core1 inherits the peer group: two neighbors export through rm-rm_out
	if n := strings.Count(res.YAML, "export: rm-rm_out"); n != 2 {
		t.Errorf("%d neighbors export through the route map, want 2 (the group's default is inherited)", n)
	}
}

// R-RTG-9, R-MIG-2: no password, key or credential reaches gateway.yml or the report, and the neighbor that had one is told so.
func TestMigrate_RRTG9_NoSecretIsCopied(t *testing.T) {
	res := bgpResult(t)
	if strings.Contains(res.YAML, "SECRET-BGP-PASSWORD") || strings.Contains(reportText(res), "SECRET-BGP-PASSWORD") {
		t.Fatal("a BGP password was copied")
	}
	for _, bad := range []string{"password", "md5", "_file"} {
		if strings.Contains(strings.ToLower(res.YAML), bad) {
			t.Errorf("gateway.yml has %q", bad)
		}
	}
	if !strings.Contains(reportText(res), "neighbor `core0`: session authentication: not migrated, set it up by hand") {
		t.Error("the report does not say that the session authentication was not migrated")
	}
}

// R-RTG-9, Q-RTG-1: everything that is not migrated is a warning that names it.
func TestMigrate_RRTG9_WarnsAboutTheRest(t *testing.T) {
	rep := reportText(bgpResult(t))
	for _, want := range []string{
		"graceful restart is on: not migrated",
		"neighbor `core1`: route reflector client: not migrated",
		"neighbor `core1`: BFD: not migrated",
		"neighbor `retired` (10.20.0.12) is disabled in the export: not migrated",
		"route map `RM_OFF` is disabled in the export: not migrated",
		"route map `RM_COMM` clause 10 matches on communities or AS paths: the clause was left out",
		"redistribution of `kernel` into BGP: not migrated",
		"FRR ospf is enabled: not migrated",
		"prefix list `V6_LIST` has an IPv6 entry",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("the report lacks a warning: %q", want)
		}
	}
	// connected is mapped; neither the disabled static redistribution nor the kernel one is
	if strings.Contains(bgpResult(t).YAML, "kernel") {
		t.Error("kernel redistribution reached gateway.yml")
	}
}

// R-RTG-9: the written file validates (the placeholders for the MACs are given) and its BGP part parses under a real BIRD.
func TestMigrate_RRTG9_WrittenFileValidatesAndParses(t *testing.T) {
	res := bgpResult(t)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("gateway.yml does not validate: %v", res.Report.Errors)
	}
	doc, err := config.Parse([]byte(res.YAML))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("validate: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	f := render.Render(m).File("/etc/bird/dmz-routing.conf")
	if f == nil || !strings.Contains(f.Content, "protocol bgp dmz_bgp_core0") {
		t.Fatal("the migrated document renders no BGP")
	}
	bin, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("bird is not installed")
	}
	dir := t.TempDir()
	inc := filepath.Join(dir, "dmz-routing.conf")
	if err := os.WriteFile(inc, []byte(f.Content), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(conf, []byte("router id 10.20.0.1;\nprotocol device {}\ninclude \""+inc+"\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-p", "-c", conf).CombinedOutput(); err != nil {
		t.Fatalf("bird -p: %v\n%s\n%s", err, out, f.Content)
	}
}

// R-RTG-9: an HA pair's export is migrated and the report says that dmzd refuses BGP under HA for now (the validator's error stays in the report).
func TestMigrate_RRTG9_HAPairIsFlagged(t *testing.T) {
	pair, err := os.ReadFile("testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	bgp, err := os.ReadFile("testdata/bgp.xml")
	if err != nil {
		t.Fatal(err)
	}
	q := string(bgp)
	q = q[strings.Index(q, "<quagga>") : strings.Index(q, "</quagga>")+len("</quagga>")]
	doc := strings.Replace(string(pair), "</OPNsense>", q+"</OPNsense>", 1)
	res, err := Convert([]byte(doc), Options{MACs: testMACs, Source: "pair+bgp.xml"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reportText(res), "this export is an HA pair: dmzd refuses routing.bgp with ha.enabled") {
		t.Error("the report does not flag the HA pair")
	}
	found := false
	for _, e := range res.Report.Errors {
		if strings.Contains(e, "routing.bgp") && strings.Contains(e, "ha.enabled") {
			found = true
		}
	}
	if !found {
		t.Errorf("the validator's refusal is not in the report errors: %v", res.Report.Errors)
	}
}

// R-RTG-9: an export without BGP is unchanged (no routing section, no BGP lines in the report).
func TestMigrate_RRTG9_NoBGPNoChange(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs})
	if strings.Contains(res.YAML, "routing:") || strings.Contains(reportText(res), "bgp") {
		t.Error("an export without quagga produced BGP output")
	}
}

// frrRange reads the prefix list forms the plugin writes.
func TestMigrate_RRTG9_PrefixRanges(t *testing.T) {
	for _, tc := range []struct {
		in, match string
		ge, le    int64 // -1: nil
		ok        bool
	}{
		{"any", "", -1, -1, true},
		{"10.0.0.0/8", "10.0.0.0/8", -1, -1, true},
		{"0.0.0.0/0 le 32", "0.0.0.0/0", -1, 32, true},
		{"10.0.0.0/8 ge 16 le 24", "10.0.0.0/8", 16, 24, true},
		{"10.0.0.0/8 ge", "", -1, -1, false},
		{"10.0.0.0/8 eq 24", "", -1, -1, false},
		{"nonsense", "", -1, -1, false},
	} {
		m, ge, le, ok := frrRange(tc.in)
		g := func(p *int64) int64 {
			if p == nil {
				return -1
			}
			return *p
		}
		if ok != tc.ok || m != tc.match || g(ge) != tc.ge || g(le) != tc.le {
			t.Errorf("%q = %q %d %d %v", tc.in, m, g(ge), g(le), ok)
		}
	}
}
