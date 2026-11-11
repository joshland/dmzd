// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Generated once from the formula's schema.validate (tools/pyvalidate.py semantics) on the reference examples with the given key changes;
// the expected error lists are the formula's, pinned here.

type set struct {
	path string
	val  any
}

type cfgCase struct {
	name, example string
	sets          []set
	want          []string
}

// del marks a key to delete.
const del = "__del__"

func applySet(t *testing.T, doc any, path string, v any) {
	t.Helper()
	keys := strings.Split(path, ".")
	cur := doc
	for _, k := range keys[:len(keys)-1] {
		switch d := cur.(type) {
		case []any:
			i, _ := strconv.Atoi(k)
			cur = d[i]
		case *config.Map:
			next, ok := d.Get(k)
			if !ok {
				nm := config.NewMap()
				d.Set(k, nm)
				next = nm
			}
			cur = next
		default:
			t.Fatalf("path %s: %T is not a container", path, cur)
		}
	}
	last := keys[len(keys)-1]
	switch d := cur.(type) {
	case []any:
		i, _ := strconv.Atoi(last)
		if v == del {
			t.Fatalf("path %s: deleting a list entry is not supported", path)
		}
		d[i] = v
	case *config.Map:
		if v == del {
			deleteKey(d, last)
			return
		}
		d.Set(last, v)
	}
}

func deleteKey(m *config.Map, key string) {
	nm := config.NewMap()
	for _, k := range m.Keys() {
		if k == key {
			continue
		}
		v, _ := m.Get(k)
		nm.Set(k, v)
	}
	*m = *nm
}

func runCfgCases(t *testing.T, cases []cfgCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", c.example))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range c.sets {
				applySet(t, doc, s.path, s.val)
			}
			got := Validate(doc)
			if len(got) == 0 {
				got = []string{}
			}
			want := c.want
			if want == nil {
				want = []string{}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("errors\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestConfig_RCFG4_Validation checks the R-CFG-4 rules of 01-config.md against the formula's error lists.
// R-CFG-4
func TestConfig_RCFG4_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"bool-string", "gateway-standalone.yml", []set{{"lan.dhcp.enabled", "yes"}}, []string{"lan.dhcp.enabled: must be true or false"}},
		{"int-bool", "gateway-ha-shared-wan.yml", []set{{"ha.vrid", true}}, []string{"ha.vrid: must be an integer 1-255"}},
		{"int-float", "gateway-ha-shared-wan.yml", []set{{"ha.vrid", 1.5}}, []string{"ha.vrid: must be an integer 1-255"}},
		{"hostname-number", "gateway-standalone.yml", []set{{"hostname", int64(123)}}, []string{"hostname: required, lowercase letters/digits/hyphens"}},
		{"hostname-quoted-numeric-ok-QCFG8", "gateway-standalone.yml", []set{{"hostname", "123"}}, []string{}},
		{"hostname-quoted-leading-zero-ok-QCFG8", "gateway-standalone.yml", []set{{"hostname", "007"}}, []string{}},
		{"reservation-hostname-quoted-numeric-ok-QCFG8", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.hostname", "7"}}, []string{}},
		{"domain-number", "gateway-standalone.yml", []set{{"lan.domain", int64(123)}}, []string{"lan.domain: invalid domain '123'"}},
		{"reservation-hostname-number", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.hostname", int64(7)}}, []string{"lan.dhcp.reservations[0].hostname: invalid hostname '7'"}},
		{"list-as-string", "gateway-standalone.yml", []set{{"wan.dns", "9.9.9.9"}}, []string{"wan.dns[0]: '9' does not appear to be an IPv4 or IPv6 address", "wan.dns[1]: '.' does not appear to be an IPv4 or IPv6 address", "wan.dns[2]: '9' does not appear to be an IPv4 or IPv6 address", "wan.dns[3]: '.' does not appear to be an IPv4 or IPv6 address", "wan.dns[4]: '9' does not appear to be an IPv4 or IPv6 address", "wan.dns[5]: '.' does not appear to be an IPv4 or IPv6 address", "wan.dns[6]: '9' does not appear to be an IPv4 or IPv6 address"}},
		{"ha-enabled-truthy-string", "gateway-ha-shared-wan.yml", []set{{"ha.enabled", "yes"}}, []string{}},
		{"ha-enabled-null", "gateway-ha-shared-wan.yml", []set{{"ha.enabled", nil}}, []string{"ha.enabled: must be true or false (or remove the ha block)"}},
		{"wan-address-number", "gateway-standalone.yml", []set{{"wan.gateway", int64(5)}}, []string{"wan.gateway: must be a string"}},
	})
}

// TestConfig_RCFG5_Validation checks the R-CFG-5 rules of 01-config.md against the formula's error lists.
// R-CFG-5
func TestConfig_RCFG5_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"top", "gateway-standalone.yml", []set{{"zzunknown", int64(1)}}, []string{"zzunknown: unknown key"}},
		{"wan", "gateway-standalone.yml", []set{{"wan.zzunknown", int64(1)}}, []string{"wan.zzunknown: unknown key"}},
		{"lan-dhcp", "gateway-standalone.yml", []set{{"lan.dhcp.zzunknown", int64(1)}}, []string{"lan.dhcp.zzunknown: unknown key"}},
		{"firewall", "gateway-standalone.yml", []set{{"firewall.zzunknown", int64(1)}}, []string{"firewall.zzunknown: unknown key"}},
		{"link-kind", "gateway-vlan.yml", []set{{"links.1.zzunknown", int64(1)}}, []string{"links[1].zzunknown: unknown key for kind 'vlan'"}},
		{"link-eth-key", "gateway-vlan.yml", []set{{"links.0.parent", "x"}}, []string{"links[0].parent: unknown key for kind 'ethernet'"}},
		{"match-key", "gateway-standalone.yml", []set{{"wan.match.zz", int64(1)}}, []string{"wan.match.zz: unknown key"}},
		{"ha", "gateway-ha-shared-wan.yml", []set{{"ha.zzunknown", int64(1)}}, []string{"ha.zzunknown: unknown key"}},
	})
}

// TestConfig_RCFG7_Validation checks the R-CFG-7 rules of 01-config.md against the formula's error lists.
// R-CFG-7
func TestConfig_RCFG7_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"kind-bad", "gateway-vlan.yml", []set{{"links.1.kind", "tunnel"}}, []string{"links[1].kind: must be one of ethernet, bond, bridge, vlan", "lan.link: 'v20' is not a declared link (links:)"}},
		{"kind-missing-no-match", "gateway-vlan.yml", []set{{"links.1.kind", del}}, []string{"links[1].kind: must be one of ethernet, bond, bridge, vlan", "lan.link: 'v20' is not a declared link (links:)"}},
		{"kind-default-ethernet", "gateway-vlan.yml", []set{{"links.0.kind", del}}, []string{}},
		{"name-reserved", "gateway-vlan.yml", []set{{"links.2.name", "main"}}, []string{"links[2].name: invalid interface name 'main'"}},
		{"name-duplicate", "gateway-vlan.yml", []set{{"links.2.name", "v20"}}, []string{"links[2].name: 'v20' is already declared"}},
		{"vlan-id-range", "gateway-vlan.yml", []set{{"links.1.id", int64(4095)}}, []string{"links[1].id: required, an integer 1-4094"}},
		{"vlan-parent-missing", "gateway-vlan.yml", []set{{"links.1.parent", del}}, []string{"links[1].parent: 'None' is not a declared link"}},
		{"mtu-range", "gateway-vlan.yml", []set{{"links.0.mtu", int64(67)}}, []string{"links[0].mtu: must be an integer 68-9216"}},
		{"ethernet-no-match", "gateway-vlan.yml", []set{{"links.0.match", del}}, []string{"links[0].match: required ({mac: ...} or {name: ...})"}},
	})
}

// TestConfig_RCFG10_Validation checks the R-CFG-10 rules of 01-config.md against the formula's error lists.
// R-CFG-10
func TestConfig_RCFG10_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"mode-dhcpv6", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "dhcpv6"}}, []string{"wan.ipv6.mode: must be one of slaac, static, tunnel (dhcpv6 and dhcpv6-pd are not supported yet)"}},
		{"mode-missing", "gateway-6in4.yml", []set{{"wan.ipv6.mode", del}}, []string{"wan.ipv6.mode: must be one of slaac, static, tunnel (dhcpv6 and dhcpv6-pd are not supported yet)"}},
		{"static-needs-address", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "static"}, {"wan.ipv6.tunnel", del}}, []string{"wan.ipv6.address: required for mode static", "wan.ipv6.gateway: required for mode static"}},
		{"slaac-with-address", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "slaac"}, {"wan.ipv6.address", "2001:db8::2/64"}}, []string{"wan.ipv6.address: not used with mode slaac", "wan.ipv6.tunnel: not used with mode slaac"}},
		{"tunnel-missing", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel", del}}, []string{"wan.ipv6.tunnel: required for mode tunnel (type, server_ipv4, client_ipv6, server_ipv6)"}},
		{"static-ok", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "static"}, {"wan.ipv6.tunnel", del}, {"wan.ipv6.address", "2001:db8:5::2/64"}, {"wan.ipv6.gateway", "fe80::1"}}, []string{}},
		{"static-prefix-too-big", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "static"}, {"wan.ipv6.tunnel", del}, {"wan.ipv6.address", "2001:db8:5::2/127"}, {"wan.ipv6.gateway", "fe80::1"}}, []string{"wan.ipv6.address: prefix must be /126 or larger"}},
		{"static-gateway-outside", "gateway-6in4.yml", []set{{"wan.ipv6.mode", "static"}, {"wan.ipv6.tunnel", del}, {"wan.ipv6.address", "2001:db8:5::2/64"}, {"wan.ipv6.gateway", "2001:db8:6::1"}}, []string{"wan.ipv6.gateway: 2001:db8:6::1 must be link-local or inside 2001:db8:5::/64"}},
	})
}

// TestConfig_RCFG11_Validation checks the R-CFG-11 rules of 01-config.md against the formula's error lists.
// R-CFG-11
func TestConfig_RCFG11_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"type-bad", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.type", "sit"}}, []string{"wan.ipv6.tunnel.type: must be one of he, 6in4"}},
		{"type-6in4", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.type", "6in4"}}, []string{}},
		{"server-ipv4-bad", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.server_ipv4", "224.0.0.1"}}, []string{"wan.ipv6.tunnel.server_ipv4: must be a unicast address"}},
		{"client-prefix-too-big", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.client_ipv6", "2001:470:1f0e:abc::2/127"}}, []string{"wan.ipv6.tunnel.client_ipv6: prefix must be /126 or larger (the broker gives a /64)", "wan.ipv6.tunnel.server_ipv6: 2001:470:1f0e:abc::1 must be inside 2001:470:1f0e:abc::2/127"}},
		{"server-ipv6-equal", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.server_ipv6", "2001:470:1f0e:abc::2"}}, []string{"wan.ipv6.tunnel.server_ipv6: must differ from client_ipv6"}},
		{"server-ipv6-outside", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.server_ipv6", "2001:db8::1"}}, []string{"wan.ipv6.tunnel.server_ipv6: 2001:db8::1 must be inside 2001:470:1f0e:abc::/64"}},
		{"mtu-range", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.mtu", int64(1279)}}, []string{"wan.ipv6.tunnel.mtu: an integer 1280-1480"}},
		{"ttl-range", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.ttl", int64(256)}}, []string{"wan.ipv6.tunnel.ttl: an integer 1-255"}},
		{"update-required-dhcp-auto", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.update", del}}, []string{"wan.ipv6.tunnel.update: required when the WAN address is dhcp and local_ipv4 is auto (the broker has to learn the new address)"}},
		{"update-url-http", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.update.url", "http://x.example/nic"}}, []string{"wan.ipv6.tunnel.update.url: an https:// URL (the update key is sent with it, so plain http is refused; default https://ipv4.tunnelbroker.net/nic/update)"}},
		{"update-tunnel-id-zero", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.update.tunnel_id", int64(0)}}, []string{"wan.ipv6.tunnel.update.tunnel_id: required, numeric"}},
		{"update-password-file-relative", "gateway-6in4.yml", []set{{"wan.ipv6.tunnel.update.password_file", "he.secret"}}, []string{"wan.ipv6.tunnel.update.password_file: required, an absolute path (mode 0600; the password never goes in gateway.yml)"}},
		{"local-ipv4-ok-static-wan", "gateway-6in4.yml", []set{{"wan.address", "203.0.113.2/29"}, {"wan.gateway", "203.0.113.1"}, {"wan.ipv6.tunnel.update", del}, {"wan.ipv6.tunnel.local_ipv4", "203.0.113.2"}}, []string{}},
	})
}

// TestConfig_RCFG14_Validation checks the R-CFG-14 rules of 01-config.md against the formula's error lists.
// R-CFG-14
func TestConfig_RCFG14_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"lease-time-low", "gateway-standalone.yml", []set{{"lan.dhcp.lease_time", int64(59)}}, []string{"lan.dhcp.lease_time: integer seconds, at least 60"}},
		{"lease-time-60", "gateway-standalone.yml", []set{{"lan.dhcp.lease_time", int64(60)}}, []string{}},
		{"enabled-not-bool", "gateway-standalone.yml", []set{{"lan.dhcp.enabled", int64(1)}}, []string{"lan.dhcp.enabled: must be true or false"}},
		{"range-required", "gateway-standalone.yml", []set{{"lan.dhcp.range", del}}, []string{"lan.dhcp.range: required when DHCP is enabled"}},
		{"range-ignored-disabled", "gateway-standalone.yml", []set{{"lan.dhcp.enabled", false}, {"lan.dhcp.range", del}}, []string{}},
		{"range-outside-network", "gateway-standalone.yml", []set{{"lan.dhcp.range", "10.11.0.100 - 10.11.0.200"}}, []string{"lan.dhcp.range: 10.11.0.100 - 10.11.0.200 is outside 10.10.0.0/24"}},
		{"range-bad", "gateway-standalone.yml", []set{{"lan.dhcp.range", "10.10.0.100"}}, []string{"lan.dhcp.range: expected 'first - last'"}},
		{"reservation-no-mac", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.mac", del}}, []string{"lan.dhcp.reservations[0].mac: expected MAC like aa:bb:cc:dd:ee:ff"}},
		{"reservation-no-ip", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.ip", del}}, []string{"lan.dhcp.reservations[0].ip: '' does not appear to be an IPv4 or IPv6 address"}},
		{"reservation-hostname-optional", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.hostname", del}}, []string{}},
		{"reservations-not-list", "gateway-standalone.yml", []set{{"lan.dhcp.reservations", "x"}}, []string{"lan.dhcp.reservations[0]: must be a mapping"}},
		{"reservation-unknown-key", "gateway-standalone.yml", []set{{"lan.dhcp.reservations.0.zz", int64(1)}}, []string{"lan.dhcp.reservations[0].zz: unknown key"}},
	})
}

// TestConfig_RCFG15_Validation checks the R-CFG-15 rules of 01-config.md against the formula's error lists.
// R-CFG-15
func TestConfig_RCFG15_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"enabled-not-bool", "gateway-standalone.yml", []set{{"lan.dns.enabled", "yes"}}, []string{"lan.dns.enabled: must be true or false"}},
		{"forwarders-bad", "gateway-standalone.yml", []set{{"lan.dns.forwarders", []any{"x"}}}, []string{"lan.dns.forwarders[0]: 'x' does not appear to be an IPv4 or IPv6 address"}},
		{"forwarders-ok", "gateway-standalone.yml", []set{{"lan.dns.forwarders", []any{"9.9.9.9"}}}, []string{}},
		{"query-log-not-bool", "gateway-standalone.yml", []set{{"lan.dns.query_log", "yes"}}, []string{"lan.dns.query_log: must be true or false"}},
		{"retain-bad", "gateway-standalone.yml", []set{{"lan.dns.query_log_retain", "2w"}}, []string{"lan.dns.query_log_retain: use a number of days or hours, e.g. 14d or 48h"}},
		{"retain-ok", "gateway-standalone.yml", []set{{"lan.dns.query_log_retain", "48h"}}, []string{}},
		{"policy-bad", "gateway-standalone.yml", []set{{"lan.dns.policy", "none"}}, []string{"lan.dns.policy: must be 'full' or 'local'"}},
		{"policy-local", "gateway-standalone.yml", []set{{"lan.dns.policy", "local"}}, []string{}},
		{"register-leases-needs-domain", "gateway-standalone.yml", []set{{"lan.dns.register_leases", true}, {"lan.domain", del}}, []string{"lan.dns.register_leases: needs lan.domain (the zone the names are registered in)"}},
		{"register-leases-ok", "gateway-standalone.yml", []set{{"lan.dns.register_leases", true}}, []string{}},
		{"unknown-key", "gateway-standalone.yml", []set{{"lan.dns.zz", int64(1)}}, []string{"lan.dns.zz: unknown key"}},
	})
}

// TestConfig_RCFG19_Validation checks the R-CFG-19 rules of 01-config.md against the formula's error lists.
// R-CFG-19
func TestConfig_RCFG19_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"shared-false-with-key", "gateway-ha-shared-wan.yml", []set{{"ha.wan.shared", false}}, []string{"ha.wan.mac: only with ha.wan.shared: true", "ha.peer_lan: only with ha.wan.shared: true", "ha.witness: only with ha.wan.shared: true", "ha.takeback: only with ha.wan.shared: true", "ha.sync_port: only with ha.wan.shared: true", "ha.sync_key_file: only with ha.wan.shared: true", "wan.address: HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true for one shared DHCP address, SPEC 9.9)", "ha.vip.wan: required for HA with a gateway-mode WAN"}},
		{"mac-multicast", "gateway-ha-shared-wan.yml", []set{{"ha.wan.mac", "01:00:5e:00:00:01"}}, []string{"ha.wan.mac: 01:00:5e:00:00:01 is a multicast address; it must be a unicast MAC"}},
		{"mac-zero", "gateway-ha-shared-wan.yml", []set{{"ha.wan.mac", "00:00:00:00:00:00"}}, []string{"ha.wan.mac: all zeros"}},
		{"mac-is-nic", "gateway-ha-shared-wan.yml", []set{{"ha.wan.mac", "aa:bb:cc:dd:ee:01"}}, []string{"ha.wan.mac: aa:bb:cc:dd:ee:01 is the MAC of one of this node's NICs; the shared MAC must be its own"}},
		{"underlay-name-is-wan", "gateway-ha-shared-wan.yml", []set{{"ha.wan.underlay_name", "wan0"}}, []string{"ha.wan.underlay_name: must differ from wan.name", "interfaces: wan/lan/ha names must be distinct"}},
		{"underlay-gateway-needs-address", "gateway-ha-shared-wan.yml", []set{{"ha.wan.underlay_gateway", "198.51.100.1"}}, []string{"ha.wan.underlay_gateway: needs ha.wan.underlay_address"}},
		{"underlay-routes-needs-gateway", "gateway-ha-shared-wan.yml", []set{{"ha.wan.underlay_address", "198.51.100.2/24"}, {"ha.wan.underlay_routes", []any{"192.0.2.0/24"}}}, []string{"ha.wan.underlay_routes: needs ha.wan.underlay_gateway"}},
		{"underlay-ok", "gateway-ha-shared-wan.yml", []set{{"ha.wan.underlay_address", "198.51.100.2/24"}, {"ha.wan.underlay_gateway", "198.51.100.1"}, {"ha.wan.underlay_routes", []any{"192.0.2.0/24"}}}, []string{}},
		{"underlay-gateway-outside", "gateway-ha-shared-wan.yml", []set{{"ha.wan.underlay_address", "198.51.100.2/24"}, {"ha.wan.underlay_gateway", "198.51.101.1"}}, []string{"ha.wan.underlay_gateway: 198.51.101.1 is outside 198.51.100.0/24"}},
		{"takeback-mode-bad", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "now"}}, []string{"ha.takeback.mode: must be one of delay, manual, window"}},
		{"takeback-delay-low", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.delay", int64(29)}}, []string{"ha.takeback.delay: integer, at least 30"}},
		{"takeback-window-required", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "window"}}, []string{"ha.takeback.window: required with mode 'window' (HH:MM-HH:MM, local time, may wrap midnight)"}},
		{"takeback-window-ok", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "window"}, {"ha.takeback.window", "02:00-04:00"}}, []string{}},
		{"takeback-window-wrap-ok", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "window"}, {"ha.takeback.window", "22:00-02:00"}}, []string{}},
		{"takeback-window-equal", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "window"}, {"ha.takeback.window", "02:00-02:00"}}, []string{"ha.takeback.window: start and end are the same"}},
		{"takeback-window-format", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.mode", "window"}, {"ha.takeback.window", "2:00-4:00"}}, []string{"ha.takeback.window: '2:00-4:00' is not HH:MM-HH:MM"}},
		{"takeback-window-with-delay-mode", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.window", "02:00-04:00"}}, []string{"ha.takeback.window: only with mode 'window'"}},
		{"takeback-max-zero", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.max", int64(0)}}, []string{"ha.takeback.max: integer, at least 1"}},
		{"takeback-period-low", "gateway-ha-shared-wan.yml", []set{{"ha.takeback.period", int64(59)}}, []string{"ha.takeback.period: integer, at least 60"}},
	})
}

// TestConfig_RCFG23_Validation checks the R-CFG-23 rules of 01-config.md against the formula's error lists.
// R-CFG-23
func TestConfig_RCFG23_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"group-range", "gateway-standalone.yml", []set{{"monitor.nflog_group", int64(65536)}}, []string{"monitor.nflog_group: must be an integer 0-65535"}},
		{"group-65535", "gateway-standalone.yml", []set{{"monitor.nflog_group", int64(65535)}}, []string{}},
		{"group-negative", "gateway-standalone.yml", []set{{"monitor.nflog_group", int64(-1)}}, []string{"monitor.nflog_group: must be an integer 0-65535"}},
		{"group-string", "gateway-standalone.yml", []set{{"monitor.nflog_group", "1"}}, []string{"monitor.nflog_group: must be an integer 0-65535"}},
		{"detail-not-bool", "gateway-standalone.yml", []set{{"monitor.detail", "yes"}}, []string{"monitor.detail: must be true or false"}},
		{"rate-negative", "gateway-standalone.yml", []set{{"monitor.nflog_rate", int64(-1)}}, []string{"monitor.nflog_rate: must be a whole number of packets per second (default 100, 0 = unlimited)"}},
		{"rate-zero", "gateway-standalone.yml", []set{{"monitor.nflog_rate", int64(0)}}, []string{}},
		{"rate-null", "gateway-standalone.yml", []set{{"monitor.nflog_rate", nil}}, []string{}},
		{"rate-bool", "gateway-standalone.yml", []set{{"monitor.nflog_rate", true}}, []string{"monitor.nflog_rate: must be a whole number of packets per second (default 100, 0 = unlimited)"}},
		{"unknown", "gateway-standalone.yml", []set{{"monitor.zz", int64(1)}}, []string{"monitor.zz: unknown key"}},
	})
}

// TestConfig_RCFG24_Validation checks the R-CFG-24 rules of 01-config.md against the formula's error lists.
// R-CFG-24
func TestConfig_RCFG24_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"flowtable-not-bool", "gateway-standalone.yml", []set{{"performance.flowtable", "on"}}, []string{"performance.flowtable: must be true or false"}},
		{"flowtable-ha", "gateway-ha-shared-wan.yml", []set{{"performance.flowtable", true}}, []string{"performance.flowtable: cannot be combined with ha (offloaded flows are not kept in sync by conntrackd)"}},
		{"counters-not-bool", "gateway-standalone.yml", []set{{"performance.rule_counters", int64(0)}}, []string{"performance.rule_counters: must be true or false"}},
		{"conntrack-low", "gateway-standalone.yml", []set{{"performance.conntrack_max", int64(1023)}}, []string{"performance.conntrack_max: must be an integer 1024-16777216"}},
		{"conntrack-low-ok", "gateway-standalone.yml", []set{{"performance.conntrack_max", int64(1024)}}, []string{}},
		{"conntrack-high", "gateway-standalone.yml", []set{{"performance.conntrack_max", int64(16777217)}}, []string{"performance.conntrack_max: must be an integer 1024-16777216"}},
		{"conntrack-high-ok", "gateway-standalone.yml", []set{{"performance.conntrack_max", int64(16777216)}}, []string{}},
		{"queues-zero", "gateway-standalone.yml", []set{{"performance.queues", int64(0)}}, []string{"performance.queues: must be an integer 1-64 (NIC queue pairs)"}},
		{"queues-64", "gateway-standalone.yml", []set{{"performance.queues", int64(64)}}, []string{}},
		{"queues-65", "gateway-standalone.yml", []set{{"performance.queues", int64(65)}}, []string{"performance.queues: must be an integer 1-64 (NIC queue pairs)"}},
		{"unknown", "gateway-standalone.yml", []set{{"performance.zz", int64(1)}}, []string{"performance.zz: unknown key"}},
	})
}

// TestConfig_RCFG25_Validation checks the R-CFG-25 rules of 01-config.md against the formula's error lists.
// R-CFG-25
func TestConfig_RCFG25_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"name-upper", "gateway-vpn-policy.yml", []set{{"vpn.Remote", "x"}}, []string{"vpn.Remote: invalid namespace name 'Remote' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)", "vpn.Remote: must be a mapping"}},
		{"name-13-chars", "gateway-ha-vpn.yml", []set{{"vpn.abcdefghijklm", "x"}}, []string{"vpn.abcdefghijklm: invalid namespace name 'abcdefghijklm' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)", "vpn.abcdefghijklm: must be a mapping"}},
		{"tunnels-not-list", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels", "x"}}, []string{"vpn.remote.tunnels: must be a list"}},
		{"transit-required", "gateway-vpn-policy.yml", []set{{"vpn.remote.transit", del}}, []string{"vpn.remote.transit: required (a /30 between the host and the namespace)"}},
		{"transit-prefix", "gateway-vpn-policy.yml", []set{{"vpn.remote.transit", "10.99.255.0/29"}}, []string{"vpn.remote.transit: must be a /30 (host .1, namespace .2)"}},
		{"tunnel-port-range", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.listen_port", int64(70000)}}, []string{"vpn.remote.tunnels[roam].listen_port: required, integer 1-65535"}},
		{"tunnel-address-required", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.address", del}}, []string{"vpn.remote.tunnels[roam].address: required (CIDR, this end of the tunnel)"}},
		{"tunnel-name-required", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.name", del}}, []string{"vpn.remote.tunnels[0].name: required, valid interface name, not a reserved word", "vpn.remote.tunnels[sites].policy.inbound.rules[1].from: unknown 'roam' (CIDR, 'lan')"}},
		{"tunnel-dns-bad", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.dns", []any{"x"}}}, []string{"vpn.remote.tunnels[roam].dns[0]: 'x' does not appear to be an IPv4 or IPv6 address"}},
		{"isolate-needs-transit", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}}, []string{"vpn.remote.tunnels[wgr0].transit: required when isolate is true (its own /30)"}},
		{"isolate-ok", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}}, []string{}},
		{"transit-without-isolate", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}}, []string{"vpn.remote.tunnels[wgr0].transit: only used when isolate is true"}},
		{"unknown-key", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.zz", int64(1)}}, []string{"vpn.remote.tunnels[0].zz: unknown key"}},
		{"endpoint-ipv6", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "[::1]:51820"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '[::1]' (IPv4 address or hostname)"}},
		{"endpoint-ok", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "vpn.example.net:51820"}}, []string{}},
	})
}

// TestConfig_RCFG27_Validation checks the R-CFG-27 rules of 01-config.md against the formula's error lists.
// R-CFG-27
func TestConfig_RCFG27_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"default-bad", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.default", "maybe"}}, []string{"vpn.remote.tunnels[roam].policy.default: must be 'allow' or 'deny'"}},
		{"inbound-default-bad", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.1.policy.inbound.default", "maybe"}}, []string{"vpn.remote.tunnels[sites].policy.inbound.default: must be 'allow' or 'deny'"}},
		{"action-bad", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.action", "allow"}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].action: must be 'permit' or 'deny'"}},
		{"action-missing", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.action", del}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].action: must be 'permit' or 'deny'"}},
		{"to-missing", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.to", del}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].to: required"}},
		{"to-slash0", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.to", "0.0.0.0/0"}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].to: 0.0.0.0/0 is ambiguous; use 'internet'"}},
		{"to-unknown-tunnel", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.to", "nope"}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].to: unknown 'nope' (CIDR, 'lan', 'internet', a tunnel name)"}},
		{"proto-bad", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.proto", "sctp"}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].proto: must be tcp, udp or icmp", "vpn.remote.tunnels[roam].policy.rules[1].ports: needs proto tcp or udp"}},
		{"ports-need-proto", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.proto", del}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].ports: needs proto tcp or udp"}},
		{"ports-icmp", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.proto", "icmp"}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].ports: needs proto tcp or udp"}},
		{"ports-range-ok", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.ports", []any{"8000-8100", int64(22)}}}, []string{}},
		{"ports-bad-range", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.ports", []any{"9-8"}}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].ports: port '9-8' out of range 1-65535"}},
		{"ports-bool", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.ports", []any{true}}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].ports: bad port True"}},
		{"ports-empty", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.1.ports", []any{}}}, []string{"vpn.remote.tunnels[roam].policy.rules[1].ports: must be a non-empty list of ports or 'low-high' ranges"}},
		{"inbound-from-internet", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.1.policy.inbound.rules.0.from", "internet"}}, []string{"vpn.remote.tunnels[sites].policy.inbound.rules[0].from: 'internet' is not valid for inbound rules"}},
		{"outbound-from-key", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules.0.from", "lan"}}, []string{"vpn.remote.tunnels[roam].policy.rules[0].from: unknown key"}},
		{"egress-not-wan", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.1.policy.egress_ip", "198.51.100.9"}}, []string{"vpn.remote.tunnels[sites].policy.egress_ip: 198.51.100.9 is not a configured WAN address (have: 203.0.113.2, 203.0.113.3, 203.0.113.4)"}},
		{"egress-needs-internet", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.1.policy.rules.1.to", "lan"}}, []string{"vpn.remote.tunnels[sites].policy.egress_ip: set but there is no 'permit to: internet' rule to use it"}},
		{"internet-allow-private-not-bool", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.internet_allow_private", "yes"}}, []string{"vpn.remote.tunnels[roam].policy.internet_allow_private: must be true or false"}},
		{"internet-allow-private-ok", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.internet_allow_private", true}}, []string{}},
		{"rules-not-list", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.policy.rules", "x"}}, []string{"vpn.remote.tunnels[roam].policy.rules: must be a list"}},
	})
}

// TestConfig_RCFG28_Validation checks the R-CFG-28 rules of 01-config.md against the formula's error lists.
// R-CFG-28
func TestConfig_RCFG28_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"mode-bad", "gateway-dns.yml", []set{{"dns.upstream.mode", "iterate"}}, []string{"dns.upstream.mode: must be 'recurse' or 'forward'", "dns.upstream.servers: only used with mode forward"}},
		{"forward-needs-servers", "gateway-dns.yml", []set{{"dns.upstream.servers", del}}, []string{"dns.upstream.servers: needed with mode forward"}},
		{"servers-only-forward", "gateway-dns.yml", []set{{"dns.upstream.mode", "recurse"}}, []string{"dns.upstream.servers: only used with mode forward"}},
		{"servers-bad", "gateway-dns.yml", []set{{"dns.upstream.servers", []any{"x"}}}, []string{"dns.upstream.servers[0]: 'x' does not appear to be an IPv4 or IPv6 address"}},
		{"dnssec-bad", "gateway-dns.yml", []set{{"dns.upstream.dnssec", "yes"}}, []string{"dns.upstream.dnssec: must be 'validate' or 'off'"}},
		{"dnssec-off", "gateway-dns.yml", []set{{"dns.upstream.dnssec", "off"}}, []string{}},
		{"host-name-required", "gateway-dns.yml", []set{{"dns.overrides.hosts.0.name", del}}, []string{"dns.overrides.hosts[0].name: required"}},
		{"host-address-required", "gateway-dns.yml", []set{{"dns.overrides.hosts.0.address", del}}, []string{"dns.overrides.hosts[0].address: required"}},
		{"host-address-list-empty", "gateway-dns.yml", []set{{"dns.overrides.hosts.0.address", []any{}}}, []string{}},
		{"host-only-unknown-zone", "gateway-dns.yml", []set{{"dns.overrides.hosts.1.only", []any{"nope"}}}, []string{"dns.overrides.hosts[1].only: no LAN zone 'nope' (zones: guest, office)"}},
		{"host-only-empty", "gateway-dns.yml", []set{{"dns.overrides.hosts.1.only", []any{}}}, []string{"dns.overrides.hosts[1].only: a list of LAN zone names"}},
		{"host-name-bad", "gateway-dns.yml", []set{{"dns.overrides.hosts.0.name", "bad name"}}, []string{"dns.overrides.hosts[0].name: invalid domain name 'bad name'"}},
		{"zone-needs-forward-or-action", "gateway-dns.yml", []set{{"dns.overrides.zones.0.action", del}}, []string{"dns.overrides.zones[0]: exactly one of forward and action", "dns.overrides.zones[0].action: one of nxdomain, refuse, address"}},
		{"zone-both", "gateway-dns.yml", []set{{"dns.overrides.zones.0.forward", []any{"10.20.0.2"}}}, []string{"dns.overrides.zones[0]: exactly one of forward and action"}},
		{"zone-action-bad", "gateway-dns.yml", []set{{"dns.overrides.zones.0.action", "drop"}}, []string{"dns.overrides.zones[0].action: one of nxdomain, refuse, address"}},
		{"zone-action-address-needs-address", "gateway-dns.yml", []set{{"dns.overrides.zones.0.action", "address"}}, []string{"dns.overrides.zones[0].address: 'None' does not appear to be an IPv4 or IPv6 address"}},
		{"zone-address-without-action", "gateway-dns.yml", []set{{"dns.overrides.zones.1.address", "10.20.0.2"}}, []string{"dns.overrides.zones[1].address: only with action address"}},
		{"zone-on-failure-bad", "gateway-dns.yml", []set{{"dns.overrides.zones.1.on_failure", "retry"}}, []string{"dns.overrides.zones[1].on_failure: must be 'servfail' or 'recurse'"}},
		{"zone-on-failure-recurse", "gateway-dns.yml", []set{{"dns.overrides.zones.1.on_failure", "recurse"}}, []string{}},
		{"zone-on-failure-with-action", "gateway-dns.yml", []set{{"dns.overrides.zones.0.on_failure", "recurse"}}, []string{"dns.overrides.zones[0].on_failure: only with forward"}},
		{"zone-via-unknown", "gateway-dns.yml", []set{{"dns.overrides.zones.1.via", "nope"}}, []string{"dns.overrides.zones[1].via: no tunnel 'nope'"}},
		{"zone-source-needs-via", "gateway-dns.yml", []set{{"dns.overrides.zones.1.source", "10.20.0.1"}}, []string{"dns.overrides.zones[1].source: only with via"}},
		{"log-retain-bad", "gateway-dns.yml", []set{{"dns.log.retain", "1w"}}, []string{"dns.log.retain: use a number of days or hours, e.g. 14d or 48h"}},
		{"log-retain-ok", "gateway-dns.yml", []set{{"dns.log.retain", "72h"}}, []string{}},
		{"unknown", "gateway-dns.yml", []set{{"dns.zz", int64(1)}}, []string{"dns.zz: unknown key"}},
	})
}

// TestConfig_RCFG32_Validation checks the R-CFG-32 rules of 01-config.md against the formula's error lists.
// R-CFG-32
func TestConfig_RCFG32_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"endpoint-0", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "vpn.example.net:51820"}}, []string{}},
		{"endpoint-1", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4:1"}}, []string{}},
		{"endpoint-2", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4:65535"}}, []string{}},
		{"endpoint-3", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "Host.Example.NET:80"}}, []string{}},
		{"endpoint-4", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4"}}, []string{"vpn.remote.tunnels[roam].endpoint: expected host:port"}},
		{"endpoint-5", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4:0"}}, []string{"vpn.remote.tunnels[roam].endpoint: port must be 1-65535"}},
		{"endpoint-6", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4:65536"}}, []string{"vpn.remote.tunnels[roam].endpoint: port must be 1-65535"}},
		{"endpoint-7", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4:80x"}}, []string{"vpn.remote.tunnels[roam].endpoint: port must be 1-65535"}},
		{"endpoint-8", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "host:"}}, []string{"vpn.remote.tunnels[roam].endpoint: port must be 1-65535"}},
		{"endpoint-9", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "host:+80"}}, []string{"vpn.remote.tunnels[roam].endpoint: port must be 1-65535"}},
		{"endpoint-10", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", ":80"}}, []string{"vpn.remote.tunnels[roam].endpoint: expected host:port"}},
		{"endpoint-11", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "[::1]:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '[::1]' (IPv4 address or hostname)"}},
		{"endpoint-12", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "::1:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '::1' (IPv4 address or hostname)"}},
		{"endpoint-13", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "1.2.3.4.5:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '1.2.3.4.5' (IPv4 address or hostname)"}},
		{"endpoint-14", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "12.34:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '12.34' (IPv4 address or hostname)"}},
		{"endpoint-15", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "a b:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host 'a b' (IPv4 address or hostname)"}},
		{"endpoint-16", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "-x.example:80"}}, []string{"vpn.remote.tunnels[roam].endpoint: invalid host '-x.example' (IPv4 address or hostname)"}},
		{"endpoint-17", "gateway-vpn-policy.yml", []set{{"vpn.remote.tunnels.0.endpoint", "localhost:80"}}, []string{}},
	})
}

// TestConfig_RCFG40_Validation checks the R-CFG-40 rules of 01-config.md against the formula's error lists.
// R-CFG-40
func TestConfig_RCFG40_Validation(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"derived-name-too-long", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}, {"vpn.remote.tunnels.0.name", "abcdefghijkl"}}, []string{"vpn.remote.tunnels[abcdefghijkl].isolate (namespace 'remote-abcdefghijkl'): invalid namespace name 'remote-abcdefghijkl' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)"}},
		{"derived-name-ok", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}, {"vpn.remote.tunnels.0.name", "abcde"}}, []string{}},
		{"derived-name-taken", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}, {"vpn.remote.tunnels.0.name", "a"}, {"vpn.remote-a.transit", "10.99.255.8/30"}}, []string{"vpn.remote-a: namespace name 'remote-a' is already in use"}},
		{"all-isolated-transit-claimed", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.4/30"}}, []string{}},
		{"all-isolated-overlap", "gateway-ha-vpn.yml", []set{{"vpn.remote.tunnels.0.isolate", true}, {"vpn.remote.tunnels.0.transit", "10.99.255.0/30"}}, []string{"subnets: vpn.remote.transit 10.99.255.0/30 overlaps vpn.remote.tunnels[wgr0].transit 10.99.255.0/30"}},
	})
}
