// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
)

// TestCheckDDNS_RDNS32_Providers: every provider of the common interface has its required fields checked by its Spec: the zone (required, optional, or
// not used), the name's suffix, the options (required, known, text), the provider's own option check and its lowest TTL.
func TestCheckDDNS_RDNS32_Providers(t *testing.T) {
	v2 := "schema_version: 2\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\nlan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\n"
	sf := ", secret_file: /etc/dmz/ddns/x.secret"
	for _, tc := range []struct{ name, entry, want string }{
		// dyndns2 and custom
		{"dyndns2", "{provider: dyndns2, name: a.example.com, options: {server: members.dyndns.org}" + sf + "}", ""},
		{"dyndns2 with a port", "{provider: dyndns2, name: a.example.com, options: {server: dyn.example.org:8443}" + sf + "}", ""},
		{"dyndns2 without the server", "{provider: dyndns2, name: a.example.com" + sf + "}", "options.server: required for dyndns2"},
		{"dyndns2 server is a URL", "{provider: dyndns2, name: a.example.com, options: {server: 'https://x.example.org/nic'}" + sf + "}", "server must be a host name"},
		{"dyndns2 has no zone", "{provider: dyndns2, name: a.example.com, zone: example.com, options: {server: x.example.org}" + sf + "}", "zone: is not used by dyndns2"},
		{"unknown option", "{provider: dyndns2, name: a.example.com, options: {server: x.example.org, user: me}" + sf + "}", "options.user: unknown option of dyndns2 (the options are server)"},
		{"option not text", "{provider: dyndns2, name: a.example.com, options: {server: 5}" + sf + "}", "options.server: must be text"},
		{"options not a mapping", "{provider: dyndns2, name: a.example.com, options: [x]" + sf + "}", "options: must be a mapping"},
		{"options on route53", "{provider: route53, name: a.example.com, options: {server: x}" + sf + "}", "options: is not used by route53"},
		{"custom", "{provider: custom, name: a.example.com, options: {url: 'https://u.example.org/up?k={secret}&ip={ip}'}" + sf + "}", ""},
		{"custom http", "{provider: custom, name: a.example.com, options: {url: 'http://u.example.org/up'}" + sf + "}", "url must be an https:// URL"},
		{"custom without the url", "{provider: custom, name: a.example.com" + sf + "}", "options.url: required for custom"},
		// token in the URL
		{"duckdns", "{provider: duckdns, name: home.duckdns.org" + sf + "}", ""},
		{"duckdns elsewhere", "{provider: duckdns, name: home.example.com" + sf + "}", "duckdns keeps only names under duckdns.org"},
		{"freemyip elsewhere", "{provider: freemyip, name: home.example.com" + sf + "}", "freemyip keeps only names under freemyip.com"},
		{"freedns", "{provider: freedns, name: a.example.com" + sf + "}", ""},
		{"namecheap", "{provider: namecheap, name: home.example.com, zone: example.com" + sf + "}", ""},
		{"namecheap needs the domain", "{provider: namecheap, name: home.example.com" + sf + "}", "zone: required for namecheap: the domain registered at Namecheap"},
		{"namecheap name outside the zone", "{provider: namecheap, name: home.example.org, zone: example.com" + sf + "}", "the name home.example.org is not inside the zone example.com"},
		{"zone is not a name", "{provider: namecheap, name: home.example.com, zone: '*.example.com'" + sf + "}", "zone: must be the domain registered at Namecheap"},
		// REST
		{"digitalocean", "{provider: digitalocean, name: a.example.com, zone: example.com" + sf + "}", ""},
		{"gandi ttl", "{provider: gandi, name: a.example.com, zone: example.com, ttl: 60" + sf + "}", "ttl: must be seconds from 300 to 86400"},
		{"gandi ttl ok", "{provider: gandi, name: a.example.com, zone: example.com, ttl: 300" + sf + "}", ""},
		{"porkbun ttl", "{provider: porkbun, name: a.example.com, zone: example.com, ttl: 300" + sf + "}", "ttl: must be seconds from 600"},
		{"godaddy ttl", "{provider: godaddy, name: a.example.com, zone: example.com, ttl: 300" + sf + "}", "ttl: must be seconds from 600"},
		{"hetzner", "{provider: hetzner, name: a.example.com, zone: example.com" + sf + "}", ""},
		{"ionos without a zone", "{provider: ionos, name: a.example.com" + sf + "}", ""},
		{"ionos zone id", "{provider: ionos, name: a.example.com, zone: f4a3e5d0-0000-4000-8000-000000000001" + sf + "}", ""},
		{"ionos zone is a name", "{provider: ionos, name: a.example.com, zone: example.com" + sf + "}", "zone: must be the zone id (a UUID)"},
		{"netcup", "{provider: netcup, name: a.example.com, zone: example.com" + sf + "}", ""},
		{"powerdns", "{provider: powerdns, name: a.example.com, zone: example.com, options: {server: 'https://pdns.example.org:8081'}" + sf + "}", ""},
		{"powerdns server without scheme", "{provider: powerdns, name: a.example.com, zone: example.com, options: {server: pdns.example.org}" + sf + "}", "server must be an http:// or https:// base URL"},
		{"azure", "{provider: azure, name: a.example.com, zone: example.com, options: {subscription: s1, resource_group: rg}" + sf + "}", ""},
		{"azure needs both options", "{provider: azure, name: a.example.com, zone: example.com, options: {subscription: s1}" + sf + "}", "options.resource_group: required for azure"},
		{"azure no options", "{provider: azure, name: a.example.com, zone: example.com" + sf + "}", "options.subscription: required for azure"},
		{"hostinger", "{provider: hostinger, name: '*.example.com', zone: example.com" + sf + "}", ""},
		{"nfsn", "{provider: nfsn, name: a.example.com, zone: example.com, ttl: 180" + sf + "}", ""},
		{"nfsn ttl", "{provider: nfsn, name: a.example.com, zone: example.com, ttl: 60" + sf + "}", "ttl: must be seconds from 180"},
		// RFC 2136
		{"rfc2136", "{provider: rfc2136, name: a.example.com, zone: example.com, options: {server: ns1.example.com}" + sf + "}", ""},
		{"rfc2136 address and port", "{provider: rfc2136, name: a.example.com, zone: example.com, options: {server: '[2001:db8::1]:5353'}" + sf + "}", ""},
		{"rfc2136 needs zone and server", "{provider: rfc2136, name: a.example.com" + sf + "}", "zone: required for rfc2136"},
		{"rfc2136 server", "{provider: rfc2136, name: a.example.com, zone: example.com" + sf + "}", "options.server: required for rfc2136"},
		// the old ones keep their rules
		{"unknown provider", "{provider: nope, name: a.example.com" + sf + "}", `"nope" is not built`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(v2 + "ddns: [" + tc.entry + "]\n"))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkDDNS(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestCheckDDNS_RDNS32_EveryProviderIsReachable: each provider name the registry holds passes validation with the fields its own Spec asks for, so a
// provider cannot be registered that no document can name.
func TestCheckDDNS_RDNS32_EveryProviderIsReachable(t *testing.T) {
	v2 := "schema_version: 2\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\nlan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\n"
	valid := map[string]string{"server": "x.example.org", "url": "https://u.example.org/{ip}", "subscription": "s", "resource_group": "r"}
	for _, n := range dd.Providers() {
		spec, ok := dd.Lookup(n)
		if !ok {
			continue
		}
		entry := "{provider: " + n + ", name: a.example.com, secret_file: /etc/dmz/ddns/x.secret"
		if spec.NameSuffix != "" {
			entry = "{provider: " + n + ", name: a" + spec.NameSuffix + ", secret_file: /etc/dmz/ddns/x.secret"
		}
		if spec.Zone == dd.ZoneRequired {
			entry += ", zone: " + "example.com"
		}
		if len(spec.Options) > 0 {
			var kv []string
			for _, o := range spec.Options {
				if o.Required {
					v := valid[o.Key]
					if n == "powerdns" && o.Key == "server" {
						v = "https://pdns.example.org"
					}
					kv = append(kv, o.Key+": '"+v+"'")
				}
			}
			entry += ", options: {" + strings.Join(kv, ", ") + "}"
		}
		entry += "}"
		doc, err := config.Parse([]byte(v2 + "ddns: [" + entry + "]\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := checkDDNS(doc.(dict)); len(got) != 0 {
			t.Errorf("%s: %s: %v", n, entry, got)
		}
	}
}

// TestDDNSZoneOK_RDNS36: the migrator's checks follow the provider's Spec.
func TestDDNSZoneOK_RDNS36(t *testing.T) {
	for _, tc := range []struct {
		prov, zone string
		ok         bool
	}{
		{"namecheap", "example.com", true}, {"namecheap", "Z0123", false}, {"gandi", "example.com", true}, {"ionos", "f4a3e5d0-0000-4000-8000-000000000001", true},
		{"ionos", "example.com", false}, {"duckdns", "example.com", false}, {"route53", "Z0123", true},
	} {
		if got := DDNSZoneOK(tc.prov, tc.zone); got != tc.ok {
			t.Errorf("DDNSZoneOK(%s, %s) = %v", tc.prov, tc.zone, got)
		}
	}
	if DDNSTTLOK("porkbun", 300) || !DDNSTTLOK("porkbun", 600) || DDNSTTLOK("gandi", 120) {
		t.Errorf("DDNSTTLOK does not follow the Spec")
	}
}
