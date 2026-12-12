// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestTime_RTIME1_Keys: time, lan.ntp and lan.dhcp.ntp_servers are schema 2 keys; the service cannot be switched off; nothing is checked against
// the admin's own arrangements (R-TIME-10): service off with a hand-set option 42 is valid.
func TestTime_RTIME1_Keys(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	v2 := func(extra string) func(string) string {
		return func(s string) string { return s + "\nschema_version: 2\n" + extra }
	}
	zone := func(old, nw string) func(string) string {
		return func(s string) string {
			if !strings.Contains(s, old) {
				t.Fatalf("%q not in the example", old)
			}
			return strings.Replace(s+"\nschema_version: 2\n", old, nw, 1)
		}
	}
	v1 := func(extra string) func(string) string { return func(s string) string { return s + extra } }
	cases := []struct {
		name string
		edit func(string) string
		want string // "" = valid
	}{
		{"plain v2", v2(""), ""},
		{"servers", v2("time:\n  servers: [pool.ntp.org, 192.0.2.7, {host: time.cloudflare.com, nts: true}, {host: p.example.net, pool: true}]\n"), ""},
		{"v1 refuses time", v1("time:\n  servers: [pool.ntp.org]\n"), "time: needs schema_version: 2"},
		{"cannot be disabled", v2("time:\n  enabled: false\n"), "time.enabled: the time service cannot be disabled"},
		{"unknown key", v2("time:\n  fudge: 1\n"), "time.fudge: unknown key"},
		{"servers not a list", v2("time:\n  servers: pool.ntp.org\n"), "time.servers: must be a list"},
		{"bad host", v2("time:\n  servers: ['Not A Host']\n"), "time.servers[0]: invalid host name"},
		{"bad entry", v2("time:\n  servers: [7]\n"), "time.servers[0]: must be a host name"},
		{"tz rule", v2("time:\n  tz: CET-1CEST,M3.5.0,M10.5.0/3\n"), ""},     // R-TIME-17
		{"tz zone", v2("time:\n  tz: Europe/Berlin\n"), ""},                  // R-TIME-17
		{"tz path", v2("time:\n  tz: :/usr/share/zoneinfo/UTC\n"), ""},       // R-TIME-17
		{"tz space", v2("time:\n  tz: 'UTC0 X'\n"), "time.tz: must be a TZ"}, // R-TIME-17: it goes into unit files
		{"tz shell", v2("time:\n  tz: 'UTC0;x'\n"), "time.tz: must be a TZ"},
		{"tz dots", v2("time:\n  tz: ../../etc/x\n"), "time.tz: must be a TZ"},
		{"tz number", v2("time:\n  tz: 5\n"), "time.tz: must be a TZ"},
		// report-130: a well-formed value that names no zone, or a broken POSIX rule, is refused
		{"tz unknown zone", v2("time:\n  tz: Europe/Berlinn\n"), "time.tz: 'Europe/Berlinn' is not a time zone name"},
		{"tz unknown word", v2("time:\n  tz: Mars\n"), "time.tz: 'Mars' is not a time zone name"},
		{"tz unknown colon zone", v2("time:\n  tz: :Nowhere/City\n"), "time.tz: 'Nowhere/City' is not a time zone name"},
		{"tz Local", v2("time:\n  tz: Local\n"), "time.tz: 'Local' is Go's name"},
		{"tz rule hours", v2("time:\n  tz: CET-25\n"), "time.tz: 'CET-25' is not a valid POSIX TZ rule"},
		{"tz rule month", v2("time:\n  tz: CET-1CEST,M13.5.0,M10.5.0/3\n"), "not a valid POSIX TZ rule"},
		{"tz rule week", v2("time:\n  tz: CET-1CEST,M3.6.0,M10.5.0\n"), "not a valid POSIX TZ rule"},
		{"tz rule one date", v2("time:\n  tz: CET-1CEST,M3.5.0\n"), "not a valid POSIX TZ rule"},
		{"tz rule short name", v2("time:\n  tz: CE-1\n"), "time.tz:"},
		{"tz colon zone", v2("time:\n  tz: :Europe/Berlin\n"), ""},
		{"tz UTC0", v2("time:\n  tz: UTC0\n"), ""},
		{"tz UTC name", v2("time:\n  tz: UTC\n"), ""},
		{"tz EST5EDT", v2("time:\n  tz: EST5EDT\n"), ""},
		{"tz angle rule", v2("time:\n  tz: <+0530>-5:30\n"), ""},
		{"tz Julian rule", v2("time:\n  tz: XST3XDT,J60/2,J300/2:30\n"), ""},
		{"tz America", v2("time:\n  tz: America/Argentina/Buenos_Aires\n"), ""},
		{"bad mapping key", v2("time:\n  servers: [{host: a.example.net, tls: true}]\n"), "time.servers[0].tls: unknown key"},
		{"nts not bool", v2("time:\n  servers: [{host: a.example.net, nts: maybe}]\n"), "time.servers[0].nts: must be true or false"},
		{"zone ntp off", zone("  mode: flat\n", "  mode: flat\n  ntp: {enabled: false}\n"), ""},
		{"ntp off, option 42 by hand", zone("    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: [192.0.2.9]\n"), ""},
		{"ntp enabled not bool", zone("  mode: flat\n", "  mode: flat\n  ntp: {enabled: 5}\n"), "lan.ntp.enabled: must be true or false"},
		{"ntp unknown key", zone("  mode: flat\n", "  mode: flat\n  ntp: {serve: true}\n"), "lan.ntp.serve: unknown key"},
		{"ntp_servers names", zone("    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: [pool.ntp.org]\n"), "lan.dhcp.ntp_servers[0]:"},
		{"ntp_servers empty", zone("    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: []\n"), "lan.dhcp.ntp_servers: must be a non-empty list"},
		{"v1 refuses lan.ntp", func(s string) string {
			return strings.Replace(s, "  mode: flat\n", "  mode: flat\n  ntp: {enabled: false}\n", 1)
		}, "lan.ntp: needs schema_version: 2"},
		{"v1 refuses ntp_servers", func(s string) string {
			return strings.Replace(s, "    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: [192.0.2.9]\n", 1)
		}, "lan.dhcp.ntp_servers: needs schema_version: 2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(c.edit(base)))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// TestTime_RTIME5_EveryZoneIsChecked: the per-zone keys of the second zone of a list are validated (and index-prefixed) like the first's,
// and the schema version is known there.
func TestTime_RTIME5_EveryZoneIsChecked(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-multi-lan.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b)+"\nschema_version: 2\n", "    to_local: [dhcp, icmp]\n", "    to_local: [dhcp, icmp]\n    ntp: {enabled: 5}\n", 1)
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	errs := strings.Join(Validate(doc), "\n")
	if !strings.Contains(errs, "lan[1].ntp.enabled: must be true or false") || strings.Contains(errs, "needs schema_version") {
		t.Errorf("errors:\n%s", errs)
	}
}
