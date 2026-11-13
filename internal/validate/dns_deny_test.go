// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

const denyBase = `hostname: fw-a
wan:
  match: {mac: '52:54:00:00:00:01'}
  address: 203.0.113.2/24
  gateway: 203.0.113.1
lan:
  match: {mac: '52:54:00:00:00:02'}
  address: 10.10.0.1/24
  dhcp: {range: 10.10.0.100 - 10.10.0.200}
`

// TestDNS_RDNSN12_DenyNamesValidation: dns.deny_names is a list of single lower-case DNS labels (R-DNSN-12 (3), Q-DNS-8).
func TestDNS_RDNSN12_DenyNamesValidation(t *testing.T) {
	cases := []struct {
		name, dns, want string // want "" = valid
	}{
		{"valid", "dns: {deny_names: [printer, proxy-1]}\n", ""},
		{"empty list", "dns: {deny_names: []}\n", ""},
		{"not a list", "dns: {deny_names: printer}\n", "dns.deny_names: must be a list of DNS labels"},
		{"dotted", "dns: {deny_names: [a.b]}\n", "dns.deny_names[0]: must be one lower-case DNS label"},
		{"upper case", "dns: {deny_names: [Printer]}\n", "dns.deny_names[0]: must be one lower-case DNS label"},
		{"not a string", "dns: {deny_names: [1.5, x]}\n", "dns.deny_names[0]: must be one lower-case DNS label"},
		{"unknown sibling still unknown", "dns: {deny_name: [x]}\n", "dns.deny_name: unknown key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(denyBase + c.dns))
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
