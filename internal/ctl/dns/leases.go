// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// LeaseName is one DHCP lease that became a DNS name.
type LeaseName struct{ Name, IP, Zone string }

// Skip is a lease that did not become a name, and why.
type Skip struct{ IP, Host, Why string }

// LeaseNames is which active Kea lease becomes which name in which zone (spec 06, R-DNS lease names; dmz/lease_names.py; R-DNSN-2 rule 4): only an
// active lease with a hostname of one DNS label, in the LAN whose network holds the address and that has dns.register_leases and a domain; the lease
// committed last wins; a name that is a reservation, a host override or the box's own is skipped. The names are sorted. The rules live in leasezones.
// R-DHCP-9 (schema 1): active leases with a hostname become <label>.<zone domain>
func LeaseNames(m *model.Model, leases []kea.Lease, now float64) ([]LeaseName, []Skip) {
	in := make([]leasezones.Lease, len(leases))
	for i, l := range leases {
		in[i] = leasezones.Lease{IP: l.IP, MAC: l.MAC, Hostname: l.Hostname, CLTT: l.CLTT, ValidLft: l.ValidLft, State: l.State}
	}
	names, sk := leasezones.FromModel(m).Names(in, now)
	out := make([]LeaseName, len(names))
	for i, n := range names {
		out[i] = LeaseName{n.Name, n.IP, n.Zone}
	}
	skipped := make([]Skip, len(sk))
	for i, s := range sk {
		skipped[i] = Skip{s.IP, s.Host, s.Why}
	}
	if len(skipped) == 0 {
		skipped = nil
	}
	return out, skipped
}

func luaStr(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// LeaseFile is /etc/dmz/dns-leases.lua for the names (dmz/lease_names.py lease_file; the inner table is written at indent 0, as the formula does).
func LeaseFile(names []LeaseName) string {
	var b strings.Builder
	b.WriteString("-- Written by `dmzctl dns leases --sync` (stage 1) from Kea's active leases; dnsdist merges it under the zones that register.\n" +
		"return {\n  hosts = {\n")
	for _, n := range names {
		b.WriteString("  [" + luaStr(n.Name) + "] = {\n  [\"a\"] = {" + luaStr(n.IP) + "},\n},\n")
	}
	b.WriteString("  },\n}\n")
	return b.String()
}
