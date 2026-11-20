// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func v6netsModel(t *testing.T, oldRP, newRP string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, oldRP) {
		t.Fatalf("example lacks %q", oldRP)
	}
	doc, err := config.Parse([]byte(strings.Replace(s, oldRP, newRP, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatal(errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R-VPN-32: the networks behind a site peer are given in both families. A tunnel with IPv4 prefixes only renders no IPv6 set, rule or route
// (the goldens prove it byte for byte); with an IPv6 prefix it gets src6_<t>, ip6 forward rules per unit, AllowedIPs and routes.
func TestVPN_RVPN32_EndpointNetworksBothFamilies(t *testing.T) {
	const old = "remote_prefixes: [192.168.60.0/24]"
	for _, tc := range []struct {
		name string
		rp   string
		nft  []string // in the main ruleset
		not  []string
		json []string // in the namespace state
	}{
		{"ipv4 only", old, nil, []string{"src6_", "ip6 saddr @src6", "ip6 daddr @src6"}, nil},
		{"both", "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]",
			[]string{"type ipv6_addr", "2001:db8:60::/48", "ip6 saddr { 2001:db8:60::/48 } jump pol_sites__site1", "ip6 daddr { 2001:db8:60::/48 } jump inb_sites__site1", "ip6 saddr @src6_sites jump pol_sites"},
			nil, []string{`"2001:db8:60::/48"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := v6netsModel(t, old, tc.rp)
			out := buildFirewall(m)
			var js strings.Builder
			for _, ns := range m.Namespaces {
				js.WriteString(pyJSONDumps(vpnState(m, ns)))
				js.WriteString(strings.Join(vpnHostRoutes(ns), "\n"))
			}
			for _, w := range tc.nft {
				if !strings.Contains(out, w) {
					t.Errorf("ruleset lacks %q", w)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("ruleset has %q", w)
				}
			}
			for _, w := range tc.json {
				if strings.Count(js.String(), w) < 3 { // allowed_ips, routes and the host route
					t.Errorf("state lacks %q three times: %s", w, js.String())
				}
			}
		})
	}
}

// R-VPN-32, R-VPN-16: a policy target may be an IPv6 CIDR; it is matched with ip6 daddr and never by the IPv4 rule.
func TestVPN_RVPN32_PolicyTargetIPv6(t *testing.T) {
	m := v6netsModel(t, "remote_prefixes: [192.168.60.0/24]", "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]")
	for _, n := range m.Namespaces {
		for _, tn := range n.Tunnels {
			for _, p := range tn.Peers {
				if p.Policy != nil && len(model.Nets6(p.Prefixes)) > 0 {
					p.Policy.Rules = append(p.Policy.Rules, model.Rule{Action: "permit", Kind: "net", Value: netip.MustParsePrefix("2001:db8:99::/48")})
				}
			}
		}
	}
	out := buildFirewall(m)
	if !strings.Contains(out, "ip6 daddr 2001:db8:99::/48 accept") {
		t.Errorf("no ip6 daddr rule for the IPv6 target:\n%s", out)
	}
	if strings.Contains(out, "ip daddr 2001:db8:99::/48") {
		t.Error("an IPv6 target was matched with ip daddr")
	}
}

// R-VPN-32 (run 664, report-30): networkd ignores an IPv6 [Route] with an IPv4 Gateway, so the host end of the veth carries fe80::1 and the IPv6
// endpoint networks route via fe80::2; a namespace with IPv4 networks only keeps its file as before.
func TestVPN_RVPN32_IPv6NextHopLinkLocal(t *testing.T) {
	const old = "remote_prefixes: [192.168.60.0/24]"
	m := v6netsModel(t, old, "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]")
	m4 := v6netsModel(t, old, old)
	seen := 0
	defer func() {
		if seen == 0 {
			t.Error("no namespace carried the IPv6 site")
		}
	}()
	for i, ns := range m.Namespaces {
		txt := vpnHostNetwork(ns)
		if !strings.Contains(strings.Join(vpnHostRoutes(ns), " "), "2001:db8:60::/48") {
			continue // a namespace without the dual-stack site
		}
		seen++
		for _, w := range []string{"Address=fe80::1/64\n", "Destination=2001:db8:60::/48\nGateway=fe80::2\n", "Destination=192.168.60.0/24\nGateway=" + ns.NsIP().String() + "\n"} {
			if !strings.Contains(txt, w) {
				t.Errorf("%s lacks %q:\n%s", ns.Name, w, txt)
			}
		}
		if t4 := vpnHostNetwork(m4.Namespaces[i]); strings.Contains(t4, "fe80") {
			t.Errorf("an IPv4-only namespace got link-local lines:\n%s", t4)
		}
	}
}

// R-VPN-32 (run 668, report-31): the namespace's input chain drops by policy, and neighbour discovery is untracked, so the host could never resolve
// fe80::2 ("Address unreachable"). A namespace with an IPv6 network accepts ND; an IPv4-only one renders as before.
func TestVPN_RVPN32_NamespaceAcceptsNeighbourDiscovery(t *testing.T) {
	const old = "remote_prefixes: [192.168.60.0/24]"
	const nd = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"
	seen := 0
	for _, ns := range v6netsModel(t, old, "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]").Namespaces {
		if nsHasV6(ns) {
			seen++
			if !strings.Contains(vpnNsNft(ns), nd) {
				t.Errorf("%s: no ND accept:\n%s", ns.Name, vpnNsNft(ns))
			}
		}
	}
	if seen == 0 {
		t.Error("no IPv6 namespace")
	}
	for _, ns := range v6netsModel(t, old, old).Namespaces {
		if strings.Contains(vpnNsNft(ns), "icmpv6") {
			t.Errorf("%s: an IPv4-only namespace has an icmpv6 rule", ns.Name)
		}
	}
}
