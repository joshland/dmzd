// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func reqExample(t *testing.T, name string) *config.Map {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return doc.(*config.Map)
}

// reqAt walks a dotted path through maps (and list indexes).
func reqAt(t *testing.T, doc any, path string) any {
	t.Helper()
	cur := doc
	for _, k := range strings.Split(path, ".") {
		switch d := cur.(type) {
		case *config.Map:
			v, ok := d.Get(k)
			if !ok {
				t.Fatalf("no key %s in %s", k, path)
			}
			cur = v
		case []any:
			i, _ := strconv.Atoi(k)
			cur = d[i]
		default:
			t.Fatalf("path %s: %T", path, cur)
		}
	}
	return cur
}

func reqResolve(t *testing.T, doc any) *Model {
	t.Helper()
	m, err := Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestConfig_RCFG41_DnsFallback: without a `dns.upstream` key the first LAN zone (in order) with dns enabled and a non-empty `forwarders` list
// sets the servers and the mode forward; any `dns.upstream` key switches the fallback off.
// R-CFG-41
func TestConfig_RCFG41_DnsFallback(t *testing.T) {
	addrs := func(m *Model) []string {
		out := []string{}
		for _, a := range m.DnsConf.Servers {
			out = append(out, a.String())
		}
		return out
	}
	cases := []struct {
		name     string
		edit     func(t *testing.T, doc *config.Map)
		mode     string
		servers  []string
		hostWant string // a host override address list is a one-entry list for a scalar (checked only when set)
	}{
		{"none: recurse", func(t *testing.T, doc *config.Map) {}, "recurse", []string{}, ""},
		{"first zone forwarders", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("forwarders", []any{"9.9.9.9", "1.1.1.1"})
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("forwarders", []any{"8.8.8.8"})
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("enabled", true)
		}, "forward", []string{"9.9.9.9", "1.1.1.1"}, ""},
		{"a zone with dns off is skipped", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("forwarders", []any{"9.9.9.9"})
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("enabled", false)
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("enabled", true)
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("forwarders", []any{"8.8.8.8"})
		}, "forward", []string{"8.8.8.8"}, ""},
		{"an empty forwarders list does not count", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("forwarders", []any{})
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("enabled", true)
			reqAt(t, doc, "lan.1.dns").(*config.Map).Set("forwarders", []any{"8.8.8.8"})
		}, "forward", []string{"8.8.8.8"}, ""},
		{"dns.upstream present: no fallback", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("forwarders", []any{"9.9.9.9"})
			up := config.NewMap()
			up.Set("mode", "recurse")
			d := config.NewMap()
			d.Set("upstream", up)
			doc.Set("dns", d)
		}, "recurse", []string{}, ""},
		{"dns.upstream forward servers win", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dns").(*config.Map).Set("forwarders", []any{"9.9.9.9"})
			up := config.NewMap()
			up.Set("mode", "forward")
			up.Set("servers", []any{"1.1.1.1"})
			d := config.NewMap()
			d.Set("upstream", up)
			doc.Set("dns", d)
		}, "forward", []string{"1.1.1.1"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := reqExample(t, "gateway-multi-lan.yml")
			c.edit(t, doc)
			m := reqResolve(t, doc)
			if m.DnsConf.Mode != c.mode || !reflect.DeepEqual(addrs(m), c.servers) {
				t.Errorf("mode %s servers %v, want %s %v", m.DnsConf.Mode, addrs(m), c.mode, c.servers)
			}
		})
	}
	// Names and values: a host address scalar becomes a one-entry list, names are lower-cased with one trailing dot (R-CFG-35), on_failure
	// defaults to servfail.
	m := reqResolve(t, reqExample(t, "gateway-dns.yml"))
	if len(m.DnsConf.Hosts) < 2 || len(m.DnsConf.Hosts[1].Addrs) != 2 || m.DnsConf.Hosts[0].Name != "nas.office.example.net." || len(m.DnsConf.Hosts[0].Addrs) != 1 {
		t.Errorf("hosts: %+v", m.DnsConf.Hosts)
	}
	if got := m.DnsConf.Zones[2].OnFailure; got != "servfail" {
		t.Errorf("on_failure %q", got)
	}
}

// TestConfig_RCFG44_DhcpLans: the DHCP zones are those with dhcp.enabled and `dhcp` in their effective service list (to_local if set, else
// firewall.lan_to_local).
// R-CFG-44
func TestConfig_RCFG44_DhcpLans(t *testing.T) {
	zones := func(m *Model) []string {
		out := []string{}
		for _, l := range m.DhcpLans() {
			out = append(out, l.Zone)
		}
		return out
	}
	cases := []struct {
		name string
		edit func(t *testing.T, doc *config.Map)
		want []string
	}{
		{"as shipped", func(t *testing.T, doc *config.Map) {}, []string{"office", "guest"}},
		{"override without dhcp", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.1").(*config.Map).Set("to_local", []any{"icmp"})
		}, []string{"office"}},
		{"empty override", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.1").(*config.Map).Set("to_local", []any{})
		}, []string{"office"}},
		{"dhcp disabled", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "lan.0.dhcp").(*config.Map).Set("enabled", false)
		}, []string{"guest"}},
		{"global list without dhcp, guest overrides with it", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "firewall").(*config.Map).Set("lan_to_local", []any{"ssh"})
		}, []string{"guest"}},
		{"both zones lose dhcp", func(t *testing.T, doc *config.Map) {
			reqAt(t, doc, "firewall").(*config.Map).Set("lan_to_local", []any{"ssh"})
			reqAt(t, doc, "lan.1").(*config.Map).Set("to_local", []any{"icmp"})
		}, []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := reqExample(t, "gateway-multi-lan.yml")
			c.edit(t, doc)
			if got := zones(reqResolve(t, doc)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("DhcpLans = %v, want %v", got, c.want)
			}
		})
	}
}

// TestConfig_RCFG24_PerformanceDefaults: rule_counters true, conntrack_max 262144, flowtable false, queues none; explicit values are kept.
// R-CFG-24
func TestConfig_RCFG24_PerformanceDefaults(t *testing.T) {
	m := reqResolve(t, reqExample(t, "gateway-standalone.yml"))
	p := m.Performance
	if p.Flowtable || !p.RuleCounters || p.ConntrackMax == nil || *p.ConntrackMax != 262144 || p.Queues != nil {
		t.Errorf("defaults: %+v", p)
	}
	doc := reqExample(t, "gateway-standalone.yml")
	perf := config.NewMap()
	perf.Set("flowtable", true)
	perf.Set("rule_counters", false)
	perf.Set("conntrack_max", int64(2048))
	perf.Set("queues", int64(2))
	doc.Set("performance", perf)
	p = reqResolve(t, doc).Performance
	if !p.Flowtable || p.RuleCounters || *p.ConntrackMax != 2048 || *p.Queues != 2 {
		t.Errorf("explicit: %+v", p)
	}
}

// TestConfig_RCFG23_MonitorDefaults: nflog_group 1, detail false, nflog_rate 100; an explicit 0 or null stays distinguishable from the default.
// R-CFG-23
func TestConfig_RCFG23_MonitorDefaults(t *testing.T) {
	cases := []struct {
		name    string
		monitor map[string]any
		group   int64
		detail  bool
		rate    *int64 // nil: no limit
	}{
		{"defaults", nil, 1, false, ptr(100)},
		{"rate 0", map[string]any{"nflog_rate": int64(0)}, 1, false, ptr(0)},
		{"rate null", map[string]any{"nflog_rate": nil}, 1, false, nil},
		{"all set", map[string]any{"nflog_group": int64(7), "detail": true, "nflog_rate": int64(5)}, 7, true, ptr(5)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := reqExample(t, "gateway-standalone.yml")
			if c.monitor != nil {
				mon := config.NewMap()
				for _, k := range []string{"nflog_group", "detail", "nflog_rate"} {
					if v, ok := c.monitor[k]; ok {
						mon.Set(k, v)
					}
				}
				doc.Set("monitor", mon)
			}
			m := reqResolve(t, doc)
			if m.NflogGroup != c.group || m.MonitorDetail != c.detail || (m.NflogRate == nil) != (c.rate == nil) ||
				(c.rate != nil && *m.NflogRate != *c.rate) {
				t.Errorf("group %d detail %v rate %v", m.NflogGroup, m.MonitorDetail, m.NflogRate)
			}
		})
	}
}

func ptr(n int64) *int64 { return &n }

// TestConfig_RVPN1_NamespaceOrder: a group's non-isolated tunnels share the namespace named after the group, created where the first of them
// appears; an isolated tunnel gets <group>-<tunnel> where it appears; a group without tunnels is still a namespace; a group whose tunnels are
// all isolated has none named after the group; groups, tunnels and peers keep file order.
// R-VPN-1
func TestConfig_RVPN1_NamespaceOrder(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	vpn := `
vpn:
  mix:
    transit: 10.99.255.0/30
    tunnels:
      - {name: t1, listen_port: 51820, address: 10.99.0.1/24, peers: [{name: p1, ip: 10.99.0.2, public_key: "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="}, {name: p0, ip: 10.99.0.3, public_key: "NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs="}]}
      - {name: iso1, isolate: true, transit: 10.99.255.4/30, listen_port: 51821, address: 10.99.1.1/24}
      - {name: t2, listen_port: 51822, address: 10.99.2.1/24}
  alliso:
    transit: 10.99.255.20/30
    tunnels:
      - {name: x, isolate: true, transit: 10.99.255.8/30, listen_port: 51823, address: 10.99.3.1/24}
  empty:
    transit: 10.99.255.12/30
  last:
    transit: 10.99.255.16/30
    tunnels:
      - {name: l1, listen_port: 51824, address: 10.99.4.1/24}
`
	doc, err := config.Parse([]byte(string(text) + vpn))
	if err != nil {
		t.Fatal(err)
	}
	m := reqResolve(t, doc)
	var names []string
	tunnels := map[string][]string{}
	for _, ns := range m.Namespaces {
		names = append(names, ns.Name)
		for _, tn := range ns.Tunnels {
			tunnels[ns.Name] = append(tunnels[ns.Name], tn.Name)
		}
	}
	if want := []string{"mix", "mix-iso1", "alliso-x", "empty", "last"}; !reflect.DeepEqual(names, want) {
		t.Errorf("namespaces %v, want %v", names, want)
	}
	if want := map[string][]string{"mix": {"t1", "t2"}, "mix-iso1": {"iso1"}, "alliso-x": {"x"}, "last": {"l1"}}; !reflect.DeepEqual(tunnels, want) {
		t.Errorf("tunnels %v, want %v", tunnels, want)
	}
	var peers []string
	for _, p := range m.Namespaces[0].Tunnels[0].Peers {
		peers = append(peers, p.Name)
	}
	if !reflect.DeepEqual(peers, []string{"p1", "p0"}) {
		t.Errorf("peers %v: file order expected", peers)
	}
	if m.Namespaces[1].Transit.String() != "10.99.255.4/30" || !m.Namespaces[1].Isolated || m.Namespaces[0].Isolated {
		t.Errorf("transit/isolated: %+v %+v", m.Namespaces[1], m.Namespaces[0])
	}
}
