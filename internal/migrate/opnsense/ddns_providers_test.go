// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

var ddnsEntryRe = regexp.MustCompile("add `ddns: \\[(.*?)\\]` \\(schema 2\\)")

// TestConvert_RDNS36_NewProvidersAreMapped: each OPNsense DynDNS service id that dmzd keeps on the common provider interface gives the `ddns:` entry to
// paste (the dyndns2 ones with their server, the zone-scoped ones with the registered domain guessed and flagged, the ones with required options with
// upper-case placeholders), the entry passes dmzd's own validation, and no credential is in the report; a service with no client is still BY HAND.
func TestConvert_RDNS36_NewProvidersAreMapped(t *testing.T) {
	for _, tc := range []struct {
		service string
		entry   string // the entry the report gives
		also    []string
	}{
		{"noip", "{provider: dyndns2, name: host.example.invalid, options: {server: dynupdate.no-ip.com}, secret_file: /etc/dmz/ddns/dyndns2.secret}", []string{"dmzd keeps dyndns2 names", "user:password"}},
		{"dyndns2", "{provider: dyndns2, name: host.example.invalid, options: {server: members.dyndns.org}, secret_file: /etc/dmz/ddns/dyndns2.secret}", nil},
		{"he-net", "{provider: dyndns2, name: host.example.invalid, options: {server: dyn.dns.he.net}, secret_file: /etc/dmz/ddns/dyndns2.secret}", nil},
		{"duckdns", "{provider: duckdns, name: host.duckdns.org, secret_file: /etc/dmz/ddns/duckdns.secret}", []string{"dmzd keeps DuckDNS names", "the account token"}},
		{"freedns", "{provider: freedns, name: host.example.invalid, secret_file: /etc/dmz/ddns/freedns.secret}", nil},
		{"njalla", "{provider: njalla, name: host.example.invalid, secret_file: /etc/dmz/ddns/njalla.secret}", nil},
		{"namecheap", "{provider: namecheap, name: host.example.invalid, zone: example.invalid, secret_file: /etc/dmz/ddns/namecheap.secret}", []string{"check each zone: it is the registered domain of the name"}},
		{"porkbun", "{provider: porkbun, name: host.example.invalid, zone: example.invalid, secret_file: /etc/dmz/ddns/porkbun.secret}", []string{"APIKEY:SECRETAPIKEY"}},
		{"digitalocean", "{provider: digitalocean, name: host.example.invalid, zone: example.invalid, secret_file: /etc/dmz/ddns/digitalocean.secret}", nil},
		{"godaddy", "{provider: godaddy, name: host.example.invalid, zone: example.invalid, secret_file: /etc/dmz/ddns/godaddy.secret}", nil},
		{"ionos-v4", "{provider: ionos, name: host.example.invalid, secret_file: /etc/dmz/ddns/ionos.secret}", []string{"dmzd keeps IONOS names"}},
		{"azure", "{provider: azure, name: host.example.invalid, zone: example.invalid, options: {subscription: SUBSCRIPTION, resource_group: RESOURCE_GROUP}, secret_file: /etc/dmz/ddns/azure.secret}",
			[]string{"replace the upper-case words in options"}},
		{"powerdns", "{provider: powerdns, name: host.example.invalid, zone: example.invalid, options: {server: https://SERVER:8081}, secret_file: /etc/dmz/ddns/powerdns.secret}", nil},
		{"rfc2136", "{provider: rfc2136, name: host.example.invalid, zone: example.invalid, options: {server: SERVER}, secret_file: /etc/dmz/ddns/rfc2136.secret}", []string{"KEYNAME:SECRET"}},
	} {
		t.Run(tc.service, func(t *testing.T) {
			host := "host.example.invalid"
			edits := [][2]string{{"<service>aws</service>", "<service>" + tc.service + "</service>"}}
			if tc.service == "duckdns" {
				host = "host.duckdns.org"
				edits = append(edits, [2]string{"host.example.invalid", host})
			}
			rep := heReport(heConvert(t, heMACs, edits...))
			if !strings.Contains(rep, "unmapped dynamic dns: "+tc.service+": "+host) || !strings.Contains(rep, "not migrated automatically") {
				t.Fatalf("no row for the service:\n%s", rep)
			}
			if !strings.Contains(rep, "add `ddns: ["+tc.entry+"]`") {
				t.Errorf("the report lacks %s:\n%s", tc.entry, rep)
			}
			for _, w := range tc.also {
				if !strings.Contains(rep, w) {
					t.Errorf("the report lacks %q:\n%s", w, rep)
				}
			}
			if strings.Contains(rep, fakePassword) {
				t.Errorf("a credential is in the report")
			}
			// the entry to paste is a valid ddns list
			var entry string
			for _, m := range ddnsEntryRe.FindAllStringSubmatch(rep, -1) {
				if strings.Contains(m[1], "provider: "+strings.SplitN(strings.SplitN(tc.entry, "provider: ", 2)[1], ",", 2)[0]) {
					entry = m[1]
				}
			}
			doc, err := config.Parse([]byte("schema_version: 2\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\nlan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\nddns: [" + entry + "]\n"))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range validate.Validate(doc) {
				if strings.Contains(e, "ddns") {
					t.Errorf("the entry %s does not validate: %s", entry, e)
				}
			}
		})
	}
}

// TestConvert_RDNS36_TheRestStaysByHand: a service dmzd has no client for is a BY HAND row, and `custom` points at the custom URL provider.
func TestConvert_RDNS36_TheRestStaysByHand(t *testing.T) {
	for _, svc := range []string{"yandex", "ionos-v6", "nsupdatev6", "cloudns", "servercow", "custom"} {
		rep := heReport(heConvert(t, heMACs, [2]string{"<service>aws</service>", "<service>" + svc + "</service>"}))
		if !strings.Contains(rep, "unmapped dynamic dns: "+svc+": host.example.invalid") || !strings.Contains(rep, "not migrated; dmzd does not keep this provider's names yet") {
			t.Errorf("%s:\n%s", svc, rep)
		}
		if hint := strings.Contains(rep, "the `custom` provider takes the URL"); hint != (svc == "custom") {
			t.Errorf("%s: custom hint %v", svc, hint)
		}
	}
	// every dyndns2 server in the table is a service the migrator maps, and the table holds no service twice
	for svc := range dd.Dyndns2Servers {
		if _, dup := ddnsServiceProvider[svc]; dup {
			t.Errorf("%s is in both tables", svc)
		}
	}
	// a service id of the second table names a registered provider
	for svc, p := range ddnsServiceProvider {
		if _, ok := dd.Lookup(p); !ok {
			t.Errorf("%s maps to %s, which is not a provider", svc, p)
		}
	}
}

// TestConvert_RDNS36_NameOutsideTheProvidersDomain: DuckDNS keeps only names under duckdns.org; another name is BY HAND, not a row that fails validation.
func TestConvert_RDNS36_NameOutsideTheProvidersDomain(t *testing.T) {
	rep := heReport(heConvert(t, heMACs, [2]string{"<service>aws</service>", "<service>duckdns</service>"}))
	if !strings.Contains(rep, "duckdns: host.example.invalid: not migrated; DuckDNS keeps only names under duckdns.org") || strings.Contains(rep, "provider: duckdns") {
		t.Errorf("report:\n%s", rep)
	}
}
