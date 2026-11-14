// SPDX-License-Identifier: GPL-2.0-only

// Package leasezones is the zone table of the lease-names daemon (/etc/dmz/leased.json, LEASED-SPEC 4.1) and the naming rules of R-DNSN-2 rule 4
// (single label, zone domain, sanitising, fixed names). It is a leaf package: the renderer writes the table, the daemon and `dmzctl dns leases` apply it.
package leasezones

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Version is the schema version of leased.json.
const Version = 1

// Zone is one DNS-enabled LAN zone with a domain.
type Zone struct {
	Zone     string   `json:"zone"`
	Domain   string   `json:"domain"`
	Register bool     `json:"register"`
	Networks []string `json:"networks"`
}

// Table is /etc/dmz/leased.json.
type Table struct {
	Version int      `json:"version"`
	HA      bool     `json:"ha"`
	Peer    bool     `json:"peer,omitempty"` // an HA peer's API is configured (admin.peer): this node's lease events are forwarded to it (Q-DNS-6)
	Node    string   `json:"node,omitempty"` // fw-a (the HA primary) or fw-b: the source of the records this node's Kea grants (R-DNSN-1)
	Zones   []Zone   `json:"zones"`
	Fixed   []string `json:"fixed"`
	Deny    []string `json:"deny,omitempty"` // dns.deny_names: labels refused besides Denied (R-DNSN-12 (3))
}

// Registers is true when some zone turns leases into names; the daemon, the Kea hook and the unit exist only then (R-DNSN-7).
func (t *Table) Registers() bool {
	for _, z := range t.Zones {
		if z.Register && z.Domain != "" {
			return true
		}
	}
	return false
}

// FromModel builds the table from the model. The fixed names are what the box answers itself: its own name, the reservations, the host overrides.
func FromModel(m *model.Model) *Table {
	t := &Table{Version: Version, HA: m.Ha != nil, Peer: m.Admin != nil && m.Admin.PeerAPI != nil, Zones: []Zone{}, Fixed: []string{}}
	if m.Ha != nil {
		t.Node = "fw-b"
		if m.Ha.IsPrimary() {
			t.Node = "fw-a"
		}
	}
	fixed := map[string]bool{}
	for _, l := range m.Lans {
		if !l.Dns.Enabled || l.Domain == nil || *l.Domain == "" {
			continue
		}
		z := Zone{Zone: l.Zone, Domain: *l.Domain, Register: l.Dns.RegisterLeases, Networks: []string{}}
		for _, n := range append(l.Networks(), l.RelayNets()...) { // R-DHCP-12: a lease of a relay subnet is a lease of the zone
			z.Networks = append(z.Networks, n.String())
		}
		t.Zones = append(t.Zones, z)
		fixed[m.Hostname+"."+*l.Domain+"."] = true
		for _, r := range l.Dhcp.Reservations {
			if r.Hostname != nil && *r.Hostname != "" {
				fixed[*r.Hostname+"."+*l.Domain+"."] = true
			}
		}
	}
	for _, h := range m.DnsConf.Hosts {
		fixed[h.Name] = true
	}
	for n := range fixed {
		t.Fixed = append(t.Fixed, n)
	}
	sort.Strings(t.Fixed)
	t.Deny = append(t.Deny, m.DnsConf.DenyNames...)
	sort.Strings(t.Deny)
	return t
}

// JSON is the file content.
func (t *Table) JSON() string {
	b, _ := json.MarshalIndent(t, "", "  ")
	return string(b) + "\n"
}

// Parse reads and checks a leased.json.
func Parse(b []byte) (*Table, error) {
	t := &Table{}
	if err := json.Unmarshal(b, t); err != nil {
		return nil, fmt.Errorf("leased.json: %w", err)
	}
	if t.Version != Version {
		return nil, fmt.Errorf("leased.json: version %d is not supported (want %d)", t.Version, Version)
	}
	for _, z := range t.Zones {
		for _, n := range z.Networks {
			if _, err := netip.ParsePrefix(n); err != nil {
				return nil, fmt.Errorf("leased.json: zone %s: network %q: %v", z.Zone, n, err)
			}
		}
	}
	return t, nil
}

// Lease is the part of a Kea lease the rules look at.
type Lease struct {
	IP, MAC, Hostname string
	CLTT, ValidLft    int64
	State             int
}

// Expiry is cltt + valid-lft.
func (l Lease) Expiry() int64 { return l.CLTT + l.ValidLft }

// Active is a lease in state 0 whose expiry is after now.
func (l Lease) Active(now float64) bool { return l.State == 0 && float64(l.Expiry()) > now }

// Name is one DHCP lease that became a DNS name.
type Name struct{ Name, IP, MAC, Zone string }

// Skip is a lease that did not become a name, and why.
type Skip struct{ IP, Host, Why string }

// Denied are the labels a LAN client may never claim through its DHCP hostname (R-DNSN-12): the names clients look up to find a proxy
// configuration (wpad), a tunnel router (isatap) or themselves (localhost).
var Denied = []string{"wpad", "isatap", "localhost"}

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Classify applies the name rules to one hostname and address (R-DNSN-2 rule 4): the FQDN and zone, or the reason it is no name. ok is false and
// why empty for a lease that is silently ignored (no hostname).
func (t *Table) Classify(hostname, ip string) (fqdn, zone, why string, ok bool) {
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if host == "" {
		return "", "", "", false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", "", "bad address", false
	}
	var zn *Zone
	for i := range t.Zones {
		z := &t.Zones[i]
		if !z.Register || z.Domain == "" || zn != nil {
			continue
		}
		for _, n := range z.Networks {
			if p, err := netip.ParsePrefix(n); err == nil && p.Contains(addr) {
				zn = z
				break
			}
		}
	}
	if zn == nil {
		return "", "", "its zone does not register lease names", false
	}
	label := host
	if strings.HasSuffix(host, "."+zn.Domain) {
		label = strings.SplitN(host, ".", 2)[0]
	}
	if !labelRE.MatchString(label) {
		return "", "", "not a single DNS label", false
	}
	for _, d := range append(append([]string(nil), Denied...), t.Deny...) {
		if label == d {
			return "", "", "that name may not be claimed through DHCP", false // R-DNSN-12
		}
	}
	fqdn = label + "." + zn.Domain + "."
	for _, f := range t.Fixed {
		if f == fqdn {
			return "", "", "that name is configured (reservation, override or the box)", false
		}
	}
	return fqdn, zn.Zone, "", true
}

// Names is which active lease becomes which name: the lease committed last wins (stable sort on cltt), a configured name is skipped. Sorted by name.
func (t *Table) Names(leases []Lease, now float64) ([]Name, []Skip) {
	sorted := append([]Lease(nil), leases...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].CLTT < sorted[j].CLTT })
	out := map[string]Name{}
	var skipped []Skip
	for _, l := range sorted {
		host := strings.TrimRight(strings.ToLower(strings.TrimSpace(l.Hostname)), ".")
		if host == "" || !l.Active(now) {
			continue
		}
		fqdn, zone, why, ok := t.Classify(host, l.IP)
		if !ok {
			skipped = append(skipped, Skip{l.IP, host, why})
			continue
		}
		if prev, ok := out[fqdn]; ok && prev.IP != l.IP {
			skipped = append(skipped, Skip{prev.IP, host, "replaced by the later lease " + l.IP})
		}
		out[fqdn] = Name{fqdn, l.IP, l.MAC, zone}
	}
	names := make([]Name, 0, len(out))
	for _, v := range out {
		names = append(names, v)
	}
	sort.Slice(names, func(i, j int) bool { return names[i].Name < names[j].Name })
	return names, skipped
}

func luaStr(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// LuaFile is /etc/dmz/dns-leases.lua for the names, with the given first comment line (LEASED-SPEC 5.1; the inner table is written at indent 0, as
// the formula does). The same names give the same bytes.
func LuaFile(header string, names []Name) string {
	var b strings.Builder
	b.WriteString("-- " + header + "\nreturn {\n  hosts = {\n")
	for _, n := range names {
		b.WriteString("  [" + luaStr(n.Name) + "] = {\n  [\"a\"] = {" + luaStr(n.IP) + "},\n},\n")
	}
	b.WriteString("  },\n}\n")
	return b.String()
}
