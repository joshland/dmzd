// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
		"redistribution of `kernel` into BGP: its other routes are not migrated",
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
	if f == nil || !strings.Contains(f.Content, "protocol bgp dmzbgp_core0") {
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

// R-RTG-9, R-RTG-8: an HA pair's export is migrated; the report says what HA means for BGP in dmzd, and the validator raises no BGP error.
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
	if !strings.Contains(reportText(res), "this export is an HA pair: in dmzd both nodes speak BGP, the standby is made less preferred") {
		t.Error("the report does not explain BGP under HA")
	}
	for _, e := range res.Report.Errors {
		if strings.Contains(e, "routing.bgp") {
			t.Errorf("the validator refuses the migrated BGP: %s", e)
		}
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

// kernelFixture is bgp.xml with two neighbors: `plain` without an outbound route map and `mapped` with one; kernel redistribution on or off.
func kernelFixture(t *testing.T, kernel bool) *Result {
	t.Helper()
	b, err := os.ReadFile("testdata/bgp.xml")
	if err != nil {
		t.Fatal(err)
	}
	b = regexp.MustCompile(`(?s)<neighbors>.*</neighbors>`).ReplaceAll(b, []byte(`<neighbors>
          <neighbor uuid="n-a"><enabled>1</enabled><description>plain</description><address>10.20.0.10</address><remoteas>64513</remoteas><defaultoriginate>0</defaultoriginate></neighbor>
          <neighbor uuid="n-b"><enabled>1</enabled><description>mapped</description><address>10.20.0.11</address><remoteas>64514</remoteas><linkedRoutemapOut>rm-out</linkedRoutemapOut></neighbor>
        </neighbors>`))
	if !kernel {
		b = regexp.MustCompile(`<redistribution uuid="rd-2"><enabled>1</enabled>`).ReplaceAll(b, []byte(`<redistribution uuid="rd-2"><enabled>0</enabled>`))
	}
	res, err := Convert(b, Options{MACs: testMACs, Source: "bgp.xml"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// R-RTG-9 (report-60): FRR's `redistribute kernel` on the *Sense box announces its kernel default route (the WAN gateway) to every neighbor without an
// outbound route map; the box's peers learn their default from it even with defaultoriginate off (the x762 export). The migrated neighbor shall get
// default_originate, or its peers lose the default at the cutover; a neighbor whose route map decides is a review row, not a guess.
func TestMigrate_RRTG9_Report60_KernelRedistributionCarriesTheDefault(t *testing.T) {
	res := kernelFixture(t, true)
	plain := regexp.MustCompile(`(?s)name: plain\n.*?(\n\s*- name:|\z)`).FindString(res.YAML)
	mapped := regexp.MustCompile(`(?s)name: mapped\n.*?(\n\s*- name:|\z)`).FindString(res.YAML)
	if !strings.Contains(plain, "default_originate: true") {
		t.Errorf("the neighbor without a route map lost the default it had from kernel redistribution:\n%s", plain)
	}
	if strings.Contains(mapped, "default_originate") {
		t.Errorf("a neighbor whose outbound route map decides got default_originate:\n%s", mapped)
	}
	rep := reportText(res)
	for _, want := range []string{
		"neighbor `plain`: the box announced its default route through the redistribution of `kernel`: written as `default_originate: true`",
		"neighbor `mapped`: the redistribution of `kernel` may announce the default route through route map",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(kernelFixture(t, false).YAML, "default_originate") {
		t.Error("default_originate without kernel redistribution")
	}
}

// report-177: an update source on a loopback is the neighbour's source only with multihop; a directly reached neighbour is left to the zone's
// address with a review row (field, 2026-12-22: sessions from lo1 stayed in Connect, the cores having no route to it).
func TestMigrate_Report177_LoopbackSourceNeedsMultihop(t *testing.T) {
	b, err := os.ReadFile("testdata/bgp.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "<lo0><if>lo0</if>", "<opt9><if>lo1</if><descr>Lo1</descr><enable>1</enable><ipaddr>10.255.0.1</ipaddr><subnet>32</subnet></opt9>\n    <lo0><if>lo0</if>", 1)
	x = strings.Replace(x, "<updatesource>lan</updatesource><nexthopself>1</nexthopself><multihop>0</multihop>", "<updatesource>opt9</updatesource><nexthopself>1</nexthopself><multihop>0</multihop>", 1)
	for _, tc := range []struct {
		name, multihop, want, review string
	}{
		{"directly reached", "0", "", "update source `opt9` (the loopback `lo1`) is not migrated"},
		{"multihop", "2", "source: lo1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Replace(x, "<updatesource>opt9</updatesource><nexthopself>1</nexthopself><multihop>0</multihop>",
				"<updatesource>opt9</updatesource><nexthopself>1</nexthopself><multihop>"+tc.multihop+"</multihop>", 1)
			res, err := Convert([]byte(in), Options{MACs: testMACs, Source: "bgp.xml"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Report.Errors) > 0 {
				t.Fatalf("the result does not validate: %v", res.Report.Errors)
			}
			if tc.want != "" && !strings.Contains(res.YAML, tc.want) {
				t.Errorf("lacks %q\n%s", tc.want, res.YAML)
			}
			if tc.want == "" && strings.Contains(res.YAML, "source: lo1") {
				t.Errorf("a directly reached neighbour has the loopback source\n%s", res.YAML)
			}
			if tc.review != "" && !strings.Contains(reportText(res), tc.review) {
				t.Errorf("no review row %q\n%s", tc.review, reportText(res))
			}
		})
	}
}

// report-179: every migrated neighbor gets a review row that dmzd believes it only inside its zone's remote_networks (field, 2026-12-22: the
// cores' routes were filtered until the zone held an envelope).
func TestMigrate_Report179_NeighborIsBelievedOnlyInsideTheZone(t *testing.T) {
	md := reportText(bgpResult(t))
	for _, n := range []string{"core0", "core1"} {
		if !strings.Contains(md, "neighbor `"+n+"`: dmzd believes a neighbor only for prefixes inside its zone's `remote_networks`") {
			t.Errorf("no review row for %s\n%s", n, md)
		}
	}
}
