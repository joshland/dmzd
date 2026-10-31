// SPDX-License-Identifier: GPL-2.0-only

package validate

import "testing"

// TestConfig_RVAL10_MultiLan: the multi-LAN validation (R-VAL-10): zone errors are rewritten to lan[i], zone 0 sees the other zones' networks, zones 1..n only
// keep errors starting with lan, duplicates are dropped. The expected lists are the formula's schema.validate.
// R-VAL-10
func TestConfig_RVAL10_MultiLan(t *testing.T) {
	runCfgCases(t, []cfgCase{
		{"lan-empty", "gateway-multi-lan.yml", []set{{"lan", []any{}}}, []string{"lan: required", "firewall.zones[0].from: 'office' is not a LAN zone (zones: )", "firewall.zones[0].to: 'guest' is not a LAN zone (zones: )", "firewall.zones[1].from: 'guest' is not a LAN zone (zones: )", "firewall.zones[1].to: 'office' is not a LAN zone (zones: )", "lan: needs at least one entry"}},
		{"zone-not-mapping", "gateway-multi-lan.yml", []set{{"lan.1", "x"}}, []string{"lan: every entry must be a mapping"}},
		{"duplicate-zone-name", "gateway-multi-lan.yml", []set{{"lan.1.name", "office"}}, []string{"lan: zone names must be unique (office, office)", "firewall.zones[0].to: 'guest' is not a LAN zone (zones: office, office)", "firewall.zones[1].from: 'guest' is not a LAN zone (zones: office, office)"}},
		{"overlapping-networks", "gateway-multi-lan.yml", []set{{"lan.1.address", "10.20.0.5/24"}}, []string{"subnets: lan 10.20.0.0/24 overlaps lan zone guest 10.20.0.0/24", "lan[1].dhcp.range: 10.30.0.100 - 10.30.0.199 is outside 10.20.0.0/24"}},
		{"zone-0-error-index", "gateway-multi-lan.yml", []set{{"lan.0.dhcp.lease_time", int64(10)}}, []string{"lan[0].dhcp.lease_time: integer seconds, at least 60"}},
		{"zone-1-error-index", "gateway-multi-lan.yml", []set{{"lan.1.dhcp.lease_time", int64(10)}}, []string{"lan[1].dhcp.lease_time: integer seconds, at least 60"}},
		{"zone-1-range-outside", "gateway-multi-lan.yml", []set{{"lan.1.dhcp.range", "10.99.0.100 - 10.99.0.150"}}, []string{"lan[1].dhcp.range: 10.99.0.100 - 10.99.0.150 is outside 10.30.0.0/24"}},
		{"same-link-twice", "gateway-multi-lan.yml", []set{{"lan.1.link", "v20"}}, []string{"lan: two zones use the same interface (v20, v20)"}},
		{"unknown-zone-in-matrix", "gateway-multi-lan.yml", []set{{"firewall.zones.0.from", "nope"}}, []string{"firewall.zones[0].from: 'nope' is not a LAN zone (zones: office, guest)"}},
		{"both-zones-bad-and-deduplicated", "gateway-multi-lan.yml", []set{{"lan.0.zz", int64(1)}, {"lan.1.zz", int64(1)}, {"lan.1.dhcp.lease_time", int64(10)}, {"lan.0.dhcp.lease_time", int64(10)}}, []string{"lan[0].zz: unknown key", "lan[0].dhcp.lease_time: integer seconds, at least 60", "lan[1].zz: unknown key", "lan[1].dhcp.lease_time: integer seconds, at least 60"}},
		{"bird-zone-reported-as-lan.mode", "gateway-multi-lan.yml", []set{{"lan.1.mode", "bird"}}, []string{"lan.mode: 'bird' is only supported with a single LAN"}},
		{"zone-name-from-link", "gateway-multi-lan.yml", []set{{"lan.0.name", del}, {"lan.1.name", del}, {"lan.1.dhcp.lease_time", int64(10)}}, []string{"firewall.zones[0].from: 'office' is not a LAN zone (zones: v20, v30)", "firewall.zones[0].to: 'guest' is not a LAN zone (zones: v20, v30)", "firewall.zones[1].from: 'guest' is not a LAN zone (zones: v20, v30)", "firewall.zones[1].to: 'office' is not a LAN zone (zones: v20, v30)", "lan[1].dhcp.lease_time: integer seconds, at least 60"}},
		{"zone-name-bad", "gateway-multi-lan.yml", []set{{"lan.1.name", "Guest Net"}}, []string{"lan[1].name: invalid zone name 'Guest Net'", "firewall.zones[0].to: 'guest' is not a LAN zone (zones: office, Guest Net)", "firewall.zones[1].from: 'guest' is not a LAN zone (zones: office, Guest Net)"}},
	})
}
