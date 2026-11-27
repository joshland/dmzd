// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestCheckDDNS_RDNS25: the `ddns` list (Q-DNS-11) is schema 2 only; each entry has a built provider (route53, cloudflare), a fully qualified name (once), a secret_file in
// /etc/dmz/ddns/ (R-SEC-41), an optional zone id in the provider's form and a ttl of 30 (Cloudflare 60) to 86400.
func TestCheckDDNS_RDNS25(t *testing.T) {
	v2 := "schema_version: 2\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\nlan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\n"
	ok := "{provider: route53, name: home.example.com, secret_file: /etc/dmz/ddns/route53.secret}"
	for _, tc := range []struct{ name, yml, want string }{
		{"absent", v2, ""},
		{"one entry", v2 + "ddns: [" + ok + "]\n", ""},
		{"all keys", v2 + "ddns: [{provider: route53, name: home.example.com., zone: Z0123456789ABC, secret_file: /etc/dmz/ddns/aws.secret, ttl: 60}]\n", ""},
		{"zone with prefix", v2 + "ddns: [{provider: route53, name: a.example.com, zone: /hostedzone/Z01, secret_file: /etc/dmz/ddns/r.secret}]\n", ""},
		{"needs schema 2", "wan: {name: wan0, match: {name: eth0}, address: dhcp}\nlan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\nddns: [" + ok + "]\n", "ddns: needs schema_version: 2"},
		{"not a list", v2 + "ddns: " + ok + "\n", "ddns: must be a list"},
		{"unknown key", v2 + "ddns: [{provider: route53, name: a.example.com, secret_file: /etc/dmz/ddns/r.secret, type: AAAA}]\n", "ddns[0].type: unknown key"},
		{"no provider", v2 + "ddns: [{name: a.example.com, secret_file: /etc/dmz/ddns/r.secret}]\n", "ddns[0].provider: required"},
		{"provider not built", v2 + "ddns: [{provider: duckdns, name: a.example.com, secret_file: /etc/dmz/ddns/r.secret}]\n", `"duckdns" is not built`},
		{"no name", v2 + "ddns: [{provider: route53, secret_file: /etc/dmz/ddns/r.secret}]\n", "ddns[0].name: required"},
		{"one label", v2 + "ddns: [{provider: route53, name: home, secret_file: /etc/dmz/ddns/r.secret}]\n", "not a fully qualified host name"},
		{"wildcard record (report-67)", v2 + "ddns: [{provider: route53, name: '*.lab.example.com', secret_file: /etc/dmz/ddns/r.secret}]\n", ""},
		{"wildcard of a zone", v2 + "ddns: [{provider: cloudflare, name: '*.example.com', secret_file: /etc/dmz/ddns/r.secret}]\n", ""},
		{"wildcard of a TLD", v2 + "ddns: [{provider: route53, name: '*.com', secret_file: /etc/dmz/ddns/r.secret}]\n", "not a fully qualified host name"},
		{"wildcard inside", v2 + "ddns: [{provider: route53, name: 'a.*.example.com', secret_file: /etc/dmz/ddns/r.secret}]\n", "not a fully qualified host name"},
		{"partial wildcard", v2 + "ddns: [{provider: route53, name: 'a*.example.com', secret_file: /etc/dmz/ddns/r.secret}]\n", "not a fully qualified host name"},
		{"twice", v2 + "ddns: [" + ok + ", {provider: route53, name: HOME.example.com., secret_file: /etc/dmz/ddns/r.secret}]\n", "is already ddns[0]"},
		{"bad zone", v2 + "ddns: [{provider: route53, name: a.example.com, zone: example.com, secret_file: /etc/dmz/ddns/r.secret}]\n", "must be a Route53 hosted zone id"},
		{"no secret", v2 + "ddns: [{provider: route53, name: a.example.com}]\n", "ddns[0].secret_file: required, for example /etc/dmz/ddns/route53.secret"},
		{"secret elsewhere", v2 + "ddns: [{provider: route53, name: a.example.com, secret_file: /root/aws.secret}]\n", "must be a file directly in /etc/dmz/ddns/"},
		{"another key's secret dir", v2 + "ddns: [{provider: route53, name: a.example.com, secret_file: /etc/dmz/he/update.secret}]\n", "must be a file directly in /etc/dmz/ddns/"},
		{"cloudflare", v2 + "ddns: [{provider: cloudflare, name: a.example.com, zone: 023e105f4ecef8ad9ca31a8372d0c353, secret_file: /etc/dmz/ddns/cloudflare.secret, ttl: 60}]\n", ""},
		{"cloudflare bad zone", v2 + "ddns: [{provider: cloudflare, name: a.example.com, zone: Z0123, secret_file: /etc/dmz/ddns/c.secret}]\n", "must be a Cloudflare zone id"},
		{"cloudflare ttl 30", v2 + "ddns: [{provider: cloudflare, name: a.example.com, secret_file: /etc/dmz/ddns/c.secret, ttl: 30}]\n", "ttl: must be seconds from 60 to 86400"},
		{"ttl too low", v2 + "ddns: [{provider: route53, name: a.example.com, secret_file: /etc/dmz/ddns/r.secret, ttl: 5}]\n", "ttl: must be seconds from 30 to 86400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkDDNS(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
	// the whole validator accepts a document with ddns (the key is known at the top level)
	doc, _ := config.Parse([]byte(v2 + "ddns: [" + ok + "]\n"))
	for _, e := range Validate(doc) {
		if strings.Contains(e, "ddns") {
			t.Errorf("Validate: %s", e)
		}
	}
}
