// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const fakePassword = "not-a-real-secret"

func heConvert(t *testing.T, opt Options, edit ...[2]string) *Result {
	t.Helper()
	b := readFile(t, "testdata/he-tunnel.xml")
	for _, e := range edit {
		if !strings.Contains(b, e[0]) {
			t.Fatalf("the fixture lacks %q", e[0])
		}
		b = strings.ReplaceAll(b, e[0], e[1])
	}
	res, err := Convert([]byte(b), opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var heMACs = Options{MACs: map[string]string{"vtnet0": "02:00:00:00:00:01", "vtnet1": "02:00:00:00:00:02"}, Source: "he-tunnel.xml"}

func heReport(r *Result) string {
	var b strings.Builder
	for _, it := range r.Report.Items {
		b.WriteString(string(it.Level) + " " + it.Area + ": " + it.Text + "\n")
	}
	return b.String()
}

// R-MIG-7 and R-MIG-12: a gif on a DHCP WAN becomes the tunnel with `update`, the tunnel id and the login read from the export's dynamic DNS account, and the
// password reference (a file), and the file validates.
func TestConvert_RMIG7_DHCPWANReadsTheTunnelIDAndLogin(t *testing.T) {
	res := heConvert(t, heMACs)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("should validate: %v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"mode: tunnel", "type: he", "server_ipv4: 192.0.2.10", "client_ipv6: 2001:db8:1234:567::2/64", "server_ipv6: 2001:db8:1234:567::1",
		"update:", "tunnel_id: 123456", "username: he-user-example", "password_file: /etc/dmz/he/update.secret"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	if strings.Contains(res.YAML, "FILL-IN-HE") {
		t.Error("placeholders left although the account is in the export")
	}
	rep := heReport(res)
	if !strings.Contains(rep, "update.secret") || !strings.Contains(rep, "never copied") {
		t.Errorf("the report does not send the admin to the secret file:\n%s", rep)
	}
	if tn := res.Overview.Tunnels; len(tn) != 1 || !tn[0].Mapped || tn[0].TunnelID != 123456 || tn[0].Username != "he-user-example" || tn[0].Key != "opt1" || tn[0].Gateway != "HE_TUNNELV6" {
		t.Errorf("overview tunnels = %+v", tn)
	}
}

// R-MIG-2: the broker password (plain in the plugin list, base64 in the legacy list) is in no output: not the file, the report, the overview.
func TestConvert_RMIG2_TunnelPasswordIsInNoOutput(t *testing.T) {
	res := heConvert(t, heMACs)
	ov, _ := json.Marshal(res.Overview)
	all := res.YAML + res.Report.Markdown() + heReport(res) + string(ov)
	for _, s := range []string{fakePassword, "bm90LWEtcmVhbC1zZWNyZXQ="} {
		if strings.Contains(all, s) {
			t.Errorf("the password %q reached an output", s)
		}
	}
}

// R-MIG-7: a static WAN needs no `update`.
func TestConvert_RMIG7_StaticWANHasNoUpdate(t *testing.T) {
	res := heConvert(t, heMACs, [2]string{"<ipaddr>dhcp</ipaddr><gateway>WAN_DHCP</gateway>", "<ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>WAN_GW</gateway>"},
		[2]string{"<gateway_item><name>WAN_DHCP</name>", "<gateway_item><name>WAN_GW</name>"}, [2]string{"<gateway>dynamic</gateway>", "<gateway>203.0.113.1</gateway>"})
	if len(res.Report.Errors) > 0 {
		t.Fatalf("should validate: %v\n%s", res.Report.Errors, res.YAML)
	}
	if !strings.Contains(res.YAML, "type: he") || strings.Contains(res.YAML, "update:") || strings.Contains(res.YAML, "123456") {
		t.Errorf("a static WAN gets the tunnel and no update:\n%s", res.YAML)
	}
}

// R-MIG-7: a DHCP WAN whose export has no broker account keeps the placeholders (and says why); two different accounts are not guessed between.
func TestConvert_RMIG7_NoAccountKeepsPlaceholders(t *testing.T) {
	for name, edit := range map[string][][2]string{
		"none":     {{"<service>he-net-tunnel</service>", "<service>aws</service>"}, {"<type>he-net-tunnelbroker</type>", "<type>route53</type>"}},
		"two":      {{"<hostnames>123456</hostnames>", "<hostnames>654321</hostnames>"}},
		"not a id": {{"<hostnames>123456</hostnames>", "<hostnames>tunnel.example.invalid</hostnames>"}, {"<host>123456</host>", "<host>x</host>"}},
	} {
		t.Run(name, func(t *testing.T) {
			res := heConvert(t, heMACs, edit...)
			if !strings.Contains(res.YAML, "tunnel_id: FILL-IN-HE-TUNNEL-ID") || !strings.Contains(res.YAML, "username: FILL-IN-HE-USERNAME") {
				t.Errorf("no placeholders:\n%s", res.YAML)
			}
			if rep := heReport(res); !strings.Contains(rep, "fill in `update.tunnel_id`") {
				t.Errorf("the report does not ask for the fields:\n%s", rep)
			}
		})
	}
}

// R-MIG-7: a tunnel not on the WAN, or lacking an address, is not migrated and says so; the overview carries the reason.
func TestConvert_RMIG7_UnmappedTunnels(t *testing.T) {
	for name, c := range map[string]struct {
		edit [2]string
		why  string
	}{
		"not on the WAN":  {[2]string{"<gif><if>wan</if>", "<gif><if>opt9</if>"}, "not on the WAN"},
		"missing address": {[2]string{"<remote-addr>192.0.2.10</remote-addr>", ""}, "lacks an address"},
	} {
		t.Run(name, func(t *testing.T) {
			res := heConvert(t, heMACs, c.edit)
			if strings.Contains(res.YAML, "type: he") {
				t.Errorf("the tunnel was written:\n%s", res.YAML)
			}
			if tn := res.Overview.Tunnels; len(tn) != 1 || tn[0].Mapped || !strings.Contains(tn[0].Why, c.why) {
				t.Errorf("overview tunnels = %+v", tn)
			}
			if !strings.Contains(heReport(res), "unmapped gif gif0") {
				t.Errorf("the report lacks the gif line:\n%s", heReport(res))
			}
		})
	}
}

// R-MIG-12: the LAN /64 is written as the zone's prefix and flagged to verify at the broker; a /64 outside the /48 of the tunnel's client address gets a
// second line; `routed:` is never written.
func TestConvert_RMIG12_RoutedPrefixIsToVerify(t *testing.T) {
	res := heConvert(t, heMACs)
	rep := heReport(res)
	if !strings.Contains(res.YAML, "prefix: 2001:db8:1234:100::/64") || strings.Contains(res.YAML, "routed") {
		t.Errorf("gateway.yml:\n%s", res.YAML)
	}
	if !strings.Contains(rep, "review lan lan ipv6: the LAN prefix 2001:db8:1234:100::/64") || !strings.Contains(rep, "tunnelbroker.net") || strings.Contains(rep, "is not inside the /48") {
		t.Errorf("inside the /48: one line to verify:\n%s", rep)
	}
	out := heConvert(t, heMACs, [2]string{"2001:db8:1234:100::1", "2001:db8:abcd:100::1"})
	if rep := heReport(out); !strings.Contains(rep, "2001:db8:abcd:100::/64 is not inside the /48 of the tunnel's client address") || !strings.Contains(rep, "verify at tunnelbroker.net") {
		t.Errorf("outside the /48:\n%s", rep)
	}
	if strings.Contains(out.YAML, "routed") {
		t.Error("`routed:` written")
	}
	// Q-V6-4, Q-V6-5: the migrator keeps writing the explicit prefix, never `assign` or `auto`.
	for _, y := range []string{res.YAML, out.YAML} {
		if strings.Contains(y, "assign") || strings.Contains(y, "auto") && strings.Contains(y, "prefix: auto") {
			t.Errorf("`assign` or `prefix: auto` written:\n%s", y)
		}
	}
}

// R-MIG-12, R-MIG-4: router advertisements are mapped only where exact: unmanaged is `ra: true`, disabled or absent is `ra: false`, and a mode that sets flags
// or serves DHCPv6 is listed as not migrated with `ra: false`.
func TestConvert_RMIG12_RouterAdvertisementsOnlyWhereExact(t *testing.T) {
	for _, c := range []struct {
		name, mode string
		ra         string
		level      string
	}{
		{"unmanaged", "unmanaged", "ra: true", "mapped"},
		{"disabled", "disabled", "ra: false", "mapped"},
		{"absent", "", "ra: false", "mapped"},
		{"assist", "assist", "ra: false", "unmapped"},
		{"managed", "managed", "ra: false", "unmapped"},
	} {
		t.Run(c.name, func(t *testing.T) {
			edit := [2]string{"<ramode>unmanaged</ramode>", "<ramode>" + c.mode + "</ramode>"}
			if c.mode == "" {
				edit = [2]string{"<dhcpdv6><lan><ramode>unmanaged</ramode></lan></dhcpdv6>", ""}
			}
			res := heConvert(t, heMACs, edit)
			if !strings.Contains(res.YAML, c.ra) {
				t.Errorf("want %q:\n%s", c.ra, res.YAML)
			}
			if !strings.Contains(heReport(res), c.level+" lan lan ra:") {
				t.Errorf("no %s line for the router advertisements:\n%s", c.level, heReport(res))
			}
			if len(res.Report.Errors) > 0 {
				t.Errorf("should validate: %v", res.Report.Errors)
			}
		})
	}
}

// R-WEB-37: the overview lists every static route with its destination, gateway name, address, interface, description and fate, and a dynamic gateway says so.
func TestOverview_RWEB37_RoutesWithTheirFate(t *testing.T) {
	res := heConvert(t, heMACs)
	rs := res.Overview.StaticRoutes
	if len(rs) != 3 {
		t.Fatalf("routes = %+v", rs)
	}
	for i, want := range []OvRoute{
		{Network: "10.88.0.0/16", Gateway: "CORE_GW", Via: "10.20.0.9", Iface: "lan", Descr: "core", Enabled: true, Fate: "mapped"},
		{Network: "2001:db8:ffff::/48", Gateway: "HE_TUNNELV6", Iface: "opt1", Descr: "over the tunnel", Enabled: true, Fate: "not migrated"},
		{Network: "10.80.0.0/16", Gateway: "CORE_GW", Via: "10.20.0.9", Iface: "lan", Descr: "off", Fate: "disabled"},
	} {
		got := rs[i]
		why := got.Why
		got.Why = ""
		if got != want || why == "" {
			t.Errorf("route %d = %+v (why %q), want %+v with a reason", i, got, why, want)
		}
	}
	if !strings.Contains(rs[1].Why, "gateway") {
		t.Errorf("the reason for the tunnel route: %q", rs[1].Why)
	}
	dyn := map[string]bool{}
	for _, g := range res.Overview.Gateways {
		dyn[g.Name] = g.Dynamic
	}
	if !dyn["WAN_DHCP"] || !dyn["HE_TUNNELV6"] || dyn["CORE_GW"] {
		t.Errorf("dynamic gateways: %v", dyn)
	}
	if g := res.Overview.Gateways[2]; !strings.Contains(g.Uses, "2 static route") {
		t.Errorf("CORE_GW uses = %q", g.Uses)
	}
	if res.Overview.Interfaces[2].Role != "tunnel" {
		t.Errorf("gif0 role = %q, want tunnel", res.Overview.Interfaces[2].Role)
	}
}

// R-WEB-37 (R-RTG-9): the BGP neighbors of the export are in the overview with the migrator's line for each.
func TestOverview_RWEB37_BGPNeighbors(t *testing.T) {
	res := convertFile(t, "testdata/bgp.xml", Options{MACs: testMACs, Source: "bgp.xml"})
	if !res.Overview.BGP || len(res.Overview.BGPNeighbors) == 0 {
		t.Fatalf("bgp %v neighbors %+v", res.Overview.BGP, res.Overview.BGPNeighbors)
	}
	for _, n := range res.Overview.BGPNeighbors {
		if n.Level == "" || n.Text == "" || !strings.Contains(n.Text, "neighbor") {
			t.Errorf("row %+v", n)
		}
	}
}

// R-WEB-38: with Page set, the report points at the page's interface step and not at the CLI's --mac.
func TestConvert_RWEB38_PageHintIsNotTheCLIFlag(t *testing.T) {
	cli := heConvert(t, Options{Source: "x"})
	page := heConvert(t, Options{Source: "x", Page: true})
	if !strings.Contains(heReport(cli), "--nic <NIC>=<role>") {
		t.Errorf("the CLI report lost its hint:\n%s", heReport(cli))
	}
	if r := heReport(page); strings.Contains(r, "--mac") || strings.Contains(r, "--nic") || !strings.Contains(r, "step 2") {
		t.Errorf("the page report:\n%s", r)
	}
	if cli.YAML != page.YAML {
		t.Error("Page changes the file")
	}
}

// R-MIG-20: every enabled dynamic DNS entry other than the HE tunnel update is its own unmapped row (service, host names; for a kept provider the
// entry to paste, with the legacy list's zone id and TTL and a secret file per entry), from both lists, with no password; the generic "section dyndnses" and "DynDNS" plugin mentions are gone; a disabled entry is not listed.
func TestConvert_RMIG20_DynDNSEntriesAreEachUnmapped(t *testing.T) {
	rep := heReport(heConvert(t, heMACs, [2]string{"<host>host.example.invalid</host><enable>1</enable></dyndns>",
		"<host>host.example.invalid</host><enable>1</enable><zoneid>Z0EXAMPLE123</zoneid><ttl>60</ttl></dyndns>"}))
	for _, want := range []string{
		// the legacy entry's zone id and TTL are carried; each OPNsense entry gets its own secret file (it keeps its own key)
		"unmapped dynamic dns: route53: host.example.invalid: not migrated automatically; dmzd keeps Route53 names: add `ddns: [{provider: route53, name: host.example.invalid, zone: Z0EXAMPLE123, ttl: 60, secret_file: /etc/dmz/ddns/route53-2.secret}]` (schema 2) and put this entry's key in it with `dmzctl secret set /etc/dmz/ddns/route53-2.secret`",
		"unmapped dynamic dns: aws: host.example.invalid on wan (\"AWS\"): not migrated automatically; dmzd keeps Route53 names: add `ddns: [{provider: route53, name: host.example.invalid, secret_file: /etc/dmz/ddns/route53.secret}]`",
		"unmapped dynamic dns: route53: host.example.invalid: not migrated automatically",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("the report lacks %q:\n%s", want, rep)
		}
	}
	for _, bad := range []string{"he-net-tunnel", "section dyndnses", "DynDNS", "not-a-real-secret"} {
		if strings.Contains(rep, bad) {
			t.Errorf("the report has %q:\n%s", bad, rep)
		}
	}
	cf := heReport(heConvert(t, heMACs, [2]string{"<service>aws</service>", "<service>cloudflare</service>"}))
	if !strings.Contains(cf, "dmzd keeps Cloudflare names: add `ddns: [{provider: cloudflare, name: host.example.invalid, secret_file: /etc/dmz/ddns/cloudflare.secret}]`") {
		t.Errorf("cloudflare:\n%s", cf)
	}
	other := heReport(heConvert(t, heMACs, [2]string{"<service>aws</service>", "<service>yandex</service>"}))
	if !strings.Contains(other, "unmapped dynamic dns: yandex: host.example.invalid on wan (\"AWS\"): not migrated; dmzd does not keep this provider's names yet") {
		t.Errorf("another provider:\n%s", other)
	}
	off := heReport(heConvert(t, heMACs, [2]string{"<enabled>1</enabled><service>aws</service>", "<enabled>0</enabled><service>aws</service>"}))
	if strings.Contains(off, "aws:") {
		t.Errorf("a disabled entry is listed:\n%s", off)
	}
}

// R-MIG-20, report-75: the DynDNS plugin's account carries its zone id and TTL into the entry to paste, as the legacy list does; without the zone the
// Route53 client must list the account's zones, which a key scoped to one zone may not do.
func TestConvert_RMIG20_Report75_PluginAccountKeepsItsZone(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"zone and ttl", "<zone>Z0EXAMPLE456</zone><ttl>120</ttl>", "{provider: route53, name: host.example.invalid, zone: Z0EXAMPLE456, ttl: 120, secret_file: /etc/dmz/ddns/route53.secret}"},
		{"the default ttl left out", "<zone>Z0EXAMPLE456</zone><ttl>300</ttl>", "{provider: route53, name: host.example.invalid, zone: Z0EXAMPLE456, secret_file: /etc/dmz/ddns/route53.secret}"},
		{"no zone", "<zone></zone>", "{provider: route53, name: host.example.invalid, secret_file: /etc/dmz/ddns/route53.secret}"},
		{"not a Route53 zone id", "<zone>example.invalid</zone>", "{provider: route53, name: host.example.invalid, secret_file: /etc/dmz/ddns/route53.secret}"},
	} {
		rep := heReport(heConvert(t, heMACs, [2]string{"<description>AWS</description>", "<description>AWS</description>" + tc.extra}))
		if !strings.Contains(rep, "add `ddns: ["+tc.want+"]`") {
			t.Errorf("%s: the report lacks %s:\n%s", tc.name, tc.want, rep)
		}
	}
}
