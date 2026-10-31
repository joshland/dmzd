// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// renderText renders a config given as YAML text; the document must be valid.
func renderText(t *testing.T, text string) *plan.Plan {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) != 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

func exampleText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goldenText(t *testing.T, example, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden", example, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// R-DNS-2. The split is fixed: dnsdist.conf depends only on whether IPv6 is on; zones, hosts, routes and log flags change only the data file.
func TestDNS_RDNS2_ConfIsStatic(t *testing.T) {
	base := exampleText(t, "gateway-dns")
	tests := []struct {
		name, from, to string
	}{
		{"new host", "      - {name: nas.office.example.net, address: 10.20.0.5}\n", "      - {name: nas.office.example.net, address: 10.20.0.5}\n      - {name: new.example.net, address: 10.1.1.1}\n"},
		{"query log off", "dns: {enabled: true, query_log: true, register_leases: true}", "dns: {enabled: true, query_log: false, register_leases: true}"},
		{"new route", "      - {zone: ads.example.com, action: nxdomain}\n", "      - {zone: ads.example.com, action: refuse}\n      - {zone: b.example.com, action: nxdomain}\n"},
		{"policy", "dns: {enabled: true, policy: local}", "dns: {enabled: true, policy: full}"},
	}
	want, _ := fileText(renderText(t, base), "/etc/dnsdist.conf")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(base, tc.from) {
				t.Fatal("mutation does not apply")
			}
			p := renderText(t, strings.Replace(base, tc.from, tc.to, 1))
			got, _ := fileText(p, "/etc/dnsdist.conf")
			if got != want {
				t.Errorf("dnsdist.conf changed")
			}
		})
	}
	for _, needle := range []string{"10.20.0.0", "office.example.net", "nas."} {
		if strings.Contains(want, needle) {
			t.Errorf("zone data %q in dnsdist.conf", needle)
		}
	}
	// the data file does change, and so does the v6 listener
	d0, _ := fileText(renderText(t, base), "/etc/dmz/dns-overrides.lua")
	d1, _ := fileText(renderText(t, strings.Replace(base, tests[0].from, tests[0].to, 1)), "/etc/dmz/dns-overrides.lua")
	if d0 == d1 {
		t.Error("data file did not change")
	}
	v6 := renderExample(t, "gateway-ipv6")
	if c, _ := fileText(v6, "/etc/dnsdist.conf"); c == want || !strings.Contains(c, `addLocal("[::]:53")`) {
		t.Error("IPv6 on must add the [::]:53 listener")
	}
	for _, f := range renderExample(t, "gateway-dns").Files {
		if f.Path == "/etc/dnsdist.conf" && !strings.Contains(strings.Join(f.Notify, ","), "dnsdist") {
			t.Errorf("a change of dnsdist.conf restarts dnsdist: %v", f.Notify)
		}
		if f.Path == "/etc/dmz/dns-overrides.lua" && strings.Join(f.Notify, ",") != "reload dnsdist" {
			t.Errorf("a change of the data file is a reload: %v", f.Notify)
		}
	}
}

// R-DNS-3. dnsdist.conf is the golden byte for byte; its order and its one variable (the IPv6 listener).
func TestDNS_RDNS3_Conf(t *testing.T) {
	for _, ex := range []string{"gateway-dns", "gateway-dns-site", "gateway-ipv6", "gateway-6in4", "gateway-ha-6in4"} {
		t.Run(ex, func(t *testing.T) {
			got, ok := fileText(renderExample(t, ex), "/etc/dnsdist.conf")
			if !ok {
				t.Fatal("no dnsdist.conf")
			}
			if want := goldenText(t, ex, "etc__dnsdist.conf"); got != want {
				t.Fatalf("differs from the golden")
			}
			v6 := strings.Contains(exampleText(t, ex), "ipv6:") // IPv6 is on when wan.ipv6 or a LAN ipv6 is set
			if has := strings.Contains(got, `addLocal("[::]:53")`); has != v6 {
				t.Errorf("[::]:53 listener present = %v, IPv6 on = %v", has, v6)
			}
			order := []string{`addLocal("0.0.0.0:53")`, "setUDPTimeout(10)", "setServFailWhenNoServer(true)", `setConsoleACL({"127.0.0.1/32"})`, "setKey(",
				`controlSocket("127.0.0.1:5199")`, `address = "127.0.0.1:5301"`, `pool = "rec"`, "checkInterval = 2", "checkTimeout = 1500", "maxCheckFailures = 2",
				"function dmzReload", `addAction(AllRule(), LuaAction(action), {name = "dmz"})`, `{name = "dmz-log"}`}
			pos := -1
			for _, s := range order {
				i := strings.Index(got[pos+1:], s)
				if i < 0 {
					t.Fatalf("%q missing or out of order", s)
				}
				pos += 1 + i
			}
			if !strings.HasSuffix(strings.TrimSpace(got), "dmzReload()") && !strings.Contains(got, "warnlog(\"dmz: \" .. rc)") {
				t.Error("the final dmzReload() call and its warnlog are missing")
			}
		})
	}
}

// R-DNS-5. dns-client.lua: root 0600, a comment, the key read, controlSocket; no secret. The key is never in the rendered files.
func TestDNS_RDNS5_ClientLua(t *testing.T) {
	p := renderExample(t, "gateway-dns")
	var f *plan.File
	for i := range p.Files {
		if p.Files[i].Path == "/etc/dmz/dns-client.lua" {
			f = p.Files[i]
		}
	}
	if f == nil {
		t.Fatal("no dns-client.lua")
	}
	if f.Mode != 0o600 || f.Owner != "root" || f.Group != "root" {
		t.Errorf("mode/owner = %o %s:%s", f.Mode, f.Owner, f.Group)
	}
	if want := goldenText(t, "gateway-dns", "etc__dmz__dns-client.lua"); f.Content != want {
		t.Errorf("content differs from the golden:\n%s", f.Content)
	}
	lines := strings.Split(strings.TrimSpace(f.Content), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "-- ") || lines[3] != `controlSocket("127.0.0.1:5199")` || !strings.Contains(f.Content, "/etc/dmz/dns-console.key") {
		t.Errorf("shape: %q", lines)
	}
	if standalone := renderExample(t, "gateway-standalone"); func() bool { _, ok := fileText(standalone, "/etc/dmz/dns-client.lua"); return ok }() {
		// standalone has DNS on too; nothing to assert about presence, only that no secret is ever rendered
		for _, f := range standalone.Files {
			if strings.Contains(f.Content, "setKey(\"") {
				t.Errorf("%s holds a key", f.Path)
			}
		}
	}
}

// R-DNS-6. The data file layout and its Lua literal rules: header, five keys in order, sorted map keys, one-line scalar lists.
func TestDNS_RDNS6_DataFile(t *testing.T) {
	for _, ex := range []string{"gateway-dns", "gateway-dns-site", "gateway-standalone", "gateway-ipv6"} {
		t.Run(ex, func(t *testing.T) {
			p := renderExample(t, ex)
			got, ok := fileText(p, "/etc/dmz/dns-overrides.lua")
			if !ok {
				t.Skip("no DNS in this example")
			}
			if want := goldenText(t, ex, "etc__dmz__dns-overrides.lua"); got != want {
				t.Fatal("differs from the golden")
			}
			lines := strings.Split(got, "\n")
			if lines[0] != "-- Generated by dmz-formula from /etc/dmz/gateway.yml - do not edit." ||
				lines[1] != "-- Read by dnsdist's dmzReload(); a change here is applied without a restart." || lines[2] != "return {" {
				t.Errorf("header: %q", lines[:3])
			}
			var keys []string
			for _, l := range lines {
				if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.Contains(l, " = ") {
					keys = append(keys, strings.Fields(l)[0])
				}
			}
			if strings.Join(keys, ",") != "zones,hosts,ptr,routes,lease_domains" {
				t.Errorf("top keys %v", keys)
			}
			if !strings.HasSuffix(got, "}\n") {
				t.Error("missing closing brace")
			}
		})
	}
	// literal rules on a config with a name that needs escaping is covered by the formula's lua(); here: stable output, and map keys sorted
	a, _ := fileText(renderExample(t, "gateway-dns"), "/etc/dmz/dns-overrides.lua")
	b, _ := fileText(renderExample(t, "gateway-dns"), "/etc/dmz/dns-overrides.lua")
	if a != b {
		t.Error("identical input must give an identical file")
	}
	for _, s := range []string{`["a"] = {"10.20.0.8", "10.20.0.9"},`, `["aaaa"] = {},`, `["only"] = {"office"},`, `["log"] = true,`} {
		if !strings.Contains(a, s) {
			t.Errorf("literal %q missing", s)
		}
	}
	if strings.Index(a, `["log"]`) > strings.Index(a, `["name"]`) || strings.Index(a, `["name"]`) > strings.Index(a, `["nets"]`) {
		t.Error("map keys are not sorted")
	}
}

// R-DNS-7. zones: LAN zones with dns.enabled in file order (nets, policy, log), then tunnels with dns: (own subnet only, full, no log).
func TestDNS_RDNS7_Zones(t *testing.T) {
	got, _ := fileText(renderExample(t, "gateway-dns"), "/etc/dmz/dns-overrides.lua")
	zones := got[strings.Index(got, "  zones = {"):strings.Index(got, "  hosts = {")]
	for _, s := range []string{`["name"] = "office"`, `["nets"] = {"10.20.0.0/24"}`, `["policy"] = "full"`, `["name"] = "guest"`, `["policy"] = "local"`} {
		if !strings.Contains(zones, s) {
			t.Errorf("zones lacks %s", s)
		}
	}
	if strings.Index(zones, `"office"`) > strings.Index(zones, `"guest"`) {
		t.Error("zones are not in file order")
	}
	if !strings.Contains(zones, `["log"] = true`) || strings.Count(zones, `["log"] = false`) != 1 {
		t.Error("query_log flags")
	}
	// a tunnel with dns: is a client zone after the LANs; only its own subnet, never remote_prefixes
	text := exampleText(t, "gateway-ha-vpn") + "dns:\n  upstream: {mode: recurse}\n"
	vp, _ := fileText(renderText(t, text), "/etc/dmz/dns-overrides.lua")
	zs := vp[strings.Index(vp, "  zones = {"):strings.Index(vp, "  hosts = {")]
	if !strings.Contains(zs, `["name"] = "wgr0"`) || !strings.Contains(zs, `["nets"] = {"10.99.0.0/24"}`) {
		t.Errorf("tunnel zone:\n%s", zs)
	}
	if i, j := strings.Index(zs, `"wgr0"`), strings.LastIndex(zs, `"policy"`); i < 0 || j < i {
		t.Error("the tunnel zone must follow the LAN zone")
	}
	if strings.Contains(zs, "172.31.1") || strings.Contains(zs, "branch1") {
		t.Error("a tunnel without dns: is a client zone")
	}
	_ = zs
}

// R-DNS-8. hosts: the box and reservations per zone with a domain, then host overrides which win; hosts built in this order.
func TestDNS_RDNS8_Hosts(t *testing.T) {
	base := exampleText(t, "gateway-dns")
	tests := []struct {
		name, text string
		want       []string // substrings of the data file
		notWant    []string
	}{
		{"box, reservation, override", base, []string{
			"[\"fw-a.office.example.net.\"] = {\n      [\"a\"] = {\"10.20.0.1\"},", "[\"printer.office.example.net.\"] = {\n      [\"a\"] = {\"10.20.0.20\"},",
			"[\"intranet.example.net.\"] = {\n      [\"a\"] = {\"10.20.0.8\", \"10.20.0.9\"},\n      [\"aaaa\"] = {},\n      [\"only\"] = {\"office\"},"}, []string{"fw-a.guest"}},
		{"override wins over a reservation", strings.Replace(base, "      - {name: nas.office.example.net, address: 10.20.0.5}\n",
			"      - {name: printer.office.example.net, address: [10.20.0.99, \"fd00::99\"]}\n", 1), []string{
			"[\"printer.office.example.net.\"] = {\n      [\"a\"] = {\"10.20.0.99\"},\n      [\"aaaa\"] = {\"fd00::99\"},"}, []string{"10.20.0.20\"}"}},
		{"HA: the zone's service address is the VIP", exampleText(t, "gateway-ha-vpn") + "dns:\n  upstream: {mode: recurse}\n",
			[]string{"[\"fw-a.lan.example.net.\"] = {\n      [\"a\"] = {\"10.10.0.254\"},", "[\"printer.lan.example.net.\"] = {\n      [\"a\"] = {\"10.10.0.20\"},"}, []string{"\"10.10.0.1\"}"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := fileText(renderText(t, tc.text), "/etc/dmz/dns-overrides.lua")
			for _, s := range tc.want {
				if !strings.Contains(got, s) {
					t.Errorf("missing %q in:\n%s", s, got)
				}
			}
			for _, s := range tc.notWant {
				if strings.Contains(got, s) {
					t.Errorf("unexpected %q", s)
				}
			}
		})
	}
}

// R-DNS-10. routes: one entry per zone override in config order, with zone/only and either action(+address) or forward, on_failure, via and the default source;
// lease_domains for registering zones.
func TestDNS_RDNS10_Routes(t *testing.T) {
	got, _ := fileText(renderExample(t, "gateway-dns"), "/etc/dmz/dns-overrides.lua")
	routes := got[strings.Index(got, "  routes = {"):strings.Index(got, "  lease_domains = {")]
	i1, i2, i3 := strings.Index(routes, "ads.example.com."), strings.Index(routes, `"ad.example.net."`), strings.Index(routes, `"example.org."`)
	if !(0 < i1 && i1 < i2 && i2 < i3) {
		t.Errorf("routes out of config order: %d %d %d", i1, i2, i3)
	}
	for _, s := range []string{`["action"] = "nxdomain"`, `["forward"] = {"10.20.0.2", "10.20.0.3"}`, `["on_failure"] = "servfail"`, `["only"] = {"office"}`} {
		if !strings.Contains(routes, s) {
			t.Errorf("routes lacks %s", s)
		}
	}
	if strings.Contains(routes, `"source"`) || strings.Contains(routes, `"via"`) {
		t.Error("source and via only with via")
	}
	if !strings.Contains(got, `["domain"] = "office.example.net.",`) || !strings.Contains(got, `["zone"] = "office",`) {
		t.Error("lease_domains")
	}
	// via: the default source is this node's own LAN address, not the VIP; an explicit source wins; an address action has its address
	text := exampleText(t, "gateway-ha-vpn") + `dns:
  overrides:
    zones:
      - {zone: corp.example.net, forward: [10.99.0.2], via: wgr0}
      - {zone: b.example.net, forward: [10.99.0.3], via: wgr0, source: 10.10.0.7, on_failure: recurse}
      - {zone: lan.example.org, forward: [10.10.0.9]}
      - {zone: x.example.org, action: address, address: 10.1.2.3}
`
	rt, _ := fileText(renderText(t, text), "/etc/dmz/dns-overrides.lua")
	rt = rt[strings.Index(rt, "  routes = {"):]
	blocks := strings.Split(rt, "    {\n")[1:]
	if len(blocks) < 4 {
		t.Fatalf("routes:\n%s", rt)
	}
	checks := []struct {
		block int
		want  []string
		not   []string
	}{
		{0, []string{`["source"] = "10.10.0.1"`, `["via"] = "wgr0"`, `["on_failure"] = "servfail"`}, nil},
		{1, []string{`["source"] = "10.10.0.7"`, `["on_failure"] = "recurse"`}, nil},
		{2, []string{`["forward"] = {"10.10.0.9"}`}, []string{"source", "via"}},
		{3, []string{`["action"] = "address"`, `["address"] = "10.1.2.3"`}, []string{"forward"}},
	}
	for _, c := range checks {
		b := blocks[c.block]
		for _, s := range c.want {
			if !strings.Contains(b, s) {
				t.Errorf("route %d lacks %s:\n%s", c.block, s, b)
			}
		}
		for _, s := range c.not {
			if strings.Contains(b, s) {
				t.Errorf("route %d has %s", c.block, s)
			}
		}
	}
}

// R-DNS-16. The semantic rules of the dns section: the formula's refusal texts (golden_errors) and single-rule mutations.
func TestDNS_RDNS16_Validation(t *testing.T) {
	dir := filepath.Join("..", "..", "reference", "golden_errors")
	for _, name := range []string{"dns-zones", "dns-hosts", "dns-upstream", "dns-upstream2", "dns-upstream3", "dns-not-mapping"} {
		t.Run(name, func(t *testing.T) {
			doc, err := config.Load(filepath.Join(dir, name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(dir, name+".errors"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(validate.Validate(doc), "\n") + "\n"; got != string(want) {
				t.Errorf("errors differ:\n got: %q\nwant: %q", got, want)
			}
		})
	}
	base := exampleText(t, "gateway-dns")
	tests := []struct {
		name, from, to, want string
	}{
		{"valid", "", "", ""},
		{"host under a blocked zone", "      - {name: nas.office.example.net, address: 10.20.0.5}\n", "      - {name: www.ads.example.com, address: 10.0.0.1}\n", "lies under a blocked zone"},
		{"zone twice", "      - {zone: ads.example.com, action: nxdomain}\n", "      - {zone: ads.example.com, action: nxdomain}\n      - {zone: ads.example.com, action: refuse}\n", "is listed twice"},
		{"source without via", "      - {zone: example.org, forward: [10.20.0.9], only: [office]}", "      - {zone: example.org, forward: [10.20.0.9], source: 10.20.0.1}", "source: only with via"},
		{"on_failure with action", "      - {zone: ads.example.com, action: nxdomain}", "      - {zone: ads.example.com, action: nxdomain, on_failure: recurse}", "on_failure: only with forward"},
		{"address action needs address", "      - {zone: ads.example.com, action: nxdomain}", "      - {zone: ads.example.com, action: address}", "address"},
		{"only names a zone", "only: [office]}", "only: [nowhere]}", "no LAN zone 'nowhere'"},
		{"register_leases needs a domain", "    domain: office.example.net\n", "", "register_leases"},
		{"forward needs servers", "    servers: [9.9.9.9, 149.112.112.112]\n", "    servers: []\n", "needed with mode forward"},
		{"bad dnssec", "  upstream:\n", "  upstream:\n    dnssec: maybe\n", "dns.upstream.dnssec"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			text := base
			if tc.from != "" {
				if !strings.Contains(text, tc.from) {
					t.Fatal("mutation does not apply")
				}
				text = strings.Replace(text, tc.from, tc.to, 1)
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := validate.Validate(doc)
			if tc.want == "" {
				if len(errs) != 0 {
					t.Fatalf("errors %v", errs)
				}
				return
			}
			if !strings.Contains(strings.Join(errs, "\n"), tc.want) {
				t.Errorf("want %q in %v", tc.want, errs)
			}
		})
	}
}
