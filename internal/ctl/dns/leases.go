// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dhcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// LeaseName is one DHCP lease that became a DNS name.
type LeaseName struct{ Name, IP, Zone string }

// Skip is a lease that did not become a name, and why.
type Skip struct{ IP, Host, Why string }

func isActive(l dhcp.Lease, now float64) bool { return l.State == 0 && float64(l.Expiry()) > now }

// LeaseNames is which active Kea lease becomes which name in which zone (spec 06, R-DNS lease names; dmz/lease_names.py): only an active lease with a
// hostname of one DNS label, in the LAN whose network holds the address and that has dns.register_leases and a domain; the lease committed last
// wins; a name that is a reservation, a host override or the box's own is skipped. The names are sorted.
func LeaseNames(m *model.Model, leases []dhcp.Lease, now float64) ([]LeaseName, []Skip) {
	var zones []*model.Lan
	fixed := map[string]bool{}
	for _, l := range m.Lans {
		if !l.Dns.Enabled {
			continue
		}
		if l.Dns.RegisterLeases && l.Domain != nil && *l.Domain != "" {
			zones = append(zones, l)
		}
		if l.Domain != nil && *l.Domain != "" {
			fixed[m.Hostname+"."+*l.Domain+"."] = true
			for _, r := range l.Dhcp.Reservations {
				if r.Hostname != nil && *r.Hostname != "" {
					fixed[*r.Hostname+"."+*l.Domain+"."] = true
				}
			}
		}
	}
	for _, h := range m.DnsConf.Hosts {
		fixed[h.Name] = true
	}
	sorted := append([]dhcp.Lease(nil), leases...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].CLTT < sorted[j].CLTT })
	out := map[string]LeaseName{}
	var skipped []Skip
	for _, l := range sorted {
		host := strings.TrimRight(strings.ToLower(strings.TrimSpace(l.Hostname)), ".")
		if host == "" || !isActive(l, now) {
			continue
		}
		addr, err := netip.ParseAddr(l.IP)
		if err != nil {
			skipped = append(skipped, Skip{l.IP, host, "bad address"})
			continue
		}
		var zone *model.Lan
		for _, z := range zones {
			for _, n := range z.Networks() {
				if n.Contains(addr) && zone == nil {
					zone = z
				}
			}
		}
		if zone == nil {
			skipped = append(skipped, Skip{l.IP, host, "its zone does not register lease names"})
			continue
		}
		label := host
		if strings.HasSuffix(host, "."+*zone.Domain) {
			label = strings.SplitN(host, ".", 2)[0]
		}
		if !labelRE.MatchString(label) {
			skipped = append(skipped, Skip{l.IP, host, "not a single DNS label"})
			continue
		}
		fqdn := label + "." + *zone.Domain + "."
		if fixed[fqdn] {
			skipped = append(skipped, Skip{l.IP, host, "that name is configured (reservation, override or the box)"})
			continue
		}
		if prev, ok := out[fqdn]; ok && prev.IP != l.IP {
			skipped = append(skipped, Skip{prev.IP, host, "replaced by the later lease " + l.IP})
		}
		out[fqdn] = LeaseName{fqdn, l.IP, zone.Zone}
	}
	names := make([]LeaseName, 0, len(out))
	for _, v := range out {
		names = append(names, v)
	}
	sort.Slice(names, func(i, j int) bool { return names[i].Name < names[j].Name })
	return names, skipped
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
