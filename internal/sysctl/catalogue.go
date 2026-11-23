// SPDX-License-Identifier: GPL-2.0-only

// Package sysctl is the v2 `sysctl` section of gateway.yml: the catalogue of known kernel keys, the typed model,
// validation and the effective settings (Q-CFG-4, docs/dev/design/sysctl-schema.md).
package sysctl

import "strings"

// Group says whether an admin may set a key under tuning/interfaces.
type Group int

const (
	// Tunable keys may be set by the admin within their range.
	Tunable Group = iota
	// Critical keys are fixed by a requirement; only sysctl.dangerous may override them (Q-CFG-4).
	Critical
	// TunableWarn keys are tunable like Tunable ones but every use produces a warning, which sysctl.silence switches off (Q-CFG-4).
	TunableWarn
)

// Type is the value type of a key.
type Type int

const (
	// Int is an integer in [Min, Max].
	Int Type = iota
	// Bool01 is 0 or 1 (a YAML bool is accepted too).
	Bool01
	// Enum is one of Allowed.
	Enum
)

// IfPlaceholder stands for the interface name in a per-interface key template.
const IfPlaceholder = "<if>"

// Entry is one catalogue key.
type Entry struct {
	Key         string // a template such as net.ipv6.conf.<if>.accept_ra for per-interface keys
	Group       Group
	Core        bool // alters a core feature: a dangerous override is a critical alert
	Type        Type
	Min, Max    int64
	Allowed     []int64
	Default     int64
	Description string
	Requirement string
	// IfField names the interfaces.<name>.ipv6 field that sets a template key ("" when none).
	IfField string
}

// PerInterface reports whether the key is a template.
func (e Entry) PerInterface() bool { return strings.Contains(e.Key, IfPlaceholder) }

// Catalogue lists every key the renderer writes (internal/render/sysctl.go) plus the per-interface keys of the v2 HA link.
// Defaults are what the renderer writes for a plain v6-on, non-HA, non-bird gateway.
var Catalogue = []Entry{
	// Critical: fixed by a requirement.
	{Key: "net.ipv4.ip_forward", Group: Critical, Core: true, Type: Bool01, Default: 1, Description: "IPv4 forwarding: the gateway's job", Requirement: "R-NET-7"},
	{Key: "net.ipv4.conf.all.rp_filter", Group: Critical, Core: true, Type: Enum, Allowed: []int64{0, 1, 2}, Default: 1, Description: "reverse-path filter (2 loose when bird is used)", Requirement: "R-BGP-7"},
	{Key: "net.ipv4.conf.default.rp_filter", Group: Critical, Core: true, Type: Enum, Allowed: []int64{0, 1, 2}, Default: 1, Description: "reverse-path filter for new interfaces", Requirement: "R-BGP-7"},
	{Key: "net.ipv4.conf.all.accept_redirects", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "ICMP redirects are never accepted", Requirement: "R-NET-7"},
	{Key: "net.ipv4.conf.default.accept_redirects", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "ICMP redirects are never accepted (new interfaces)", Requirement: "R-NET-7"},
	{Key: "net.ipv4.conf.all.send_redirects", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "ICMP redirects are never sent", Requirement: "R-NET-7"},
	{Key: "net.ipv4.conf.all.accept_source_route", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "source-routed packets are dropped", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.all.disable_ipv6", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "global IPv6 switch (1 when no zone has IPv6)", Requirement: "R-V6-2"},
	{Key: "net.ipv6.conf.default.disable_ipv6", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "IPv6 switch for new interfaces", Requirement: "R-V6-2"},
	{Key: "net.ipv6.conf.all.forwarding", Group: Critical, Core: true, Type: Bool01, Default: 1, Description: "IPv6 forwarding", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.default.accept_ra", Group: Critical, Core: true, Type: Enum, Allowed: []int64{0, 1, 2}, Default: 0, Description: "no router advertisements on the LANs", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.all.accept_redirects", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "ICMPv6 redirects are never accepted", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.default.accept_redirects", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "ICMPv6 redirects are never accepted (new interfaces)", Requirement: "R-NET-7"},
	{Key: "net.netfilter.nf_conntrack_tcp_loose", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "mid-stream pickup (0 single node, 1 with HA)", Requirement: "R-HA-14"},
	{Key: "net.netfilter.nf_conntrack_tcp_be_liberal", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "out-of-window segments (1 with HA)", Requirement: "R-HA-14"},
	{Key: "net.ipv4.ip_nonlocal_bind", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "VIP binding (HA)", Requirement: "R-HA-14"},
	{Key: "net.ipv6.ip_nonlocal_bind", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "VIP binding (HA)", Requirement: "R-HA-14"},
	{Key: "net.ipv4.conf." + IfPlaceholder + ".arp_ignore", Group: Critical, Core: true, Type: Int, Min: 0, Max: 8, Default: 0, Description: "shared WAN port ARP handling", Requirement: "R-HA-14"},
	{Key: "net.ipv4.conf." + IfPlaceholder + ".arp_announce", Group: Critical, Core: true, Type: Int, Min: 0, Max: 2, Default: 0, Description: "shared WAN port ARP handling", Requirement: "R-HA-14"},
	{Key: "net.ipv4.conf." + IfPlaceholder + ".arp_filter", Group: Critical, Core: true, Type: Bool01, Default: 0, Description: "shared WAN port ARP handling", Requirement: "R-HA-14"},

	// TunableWarn: tunable within the range, every use is a warning the admin can silence (sysctl.silence).
	{Key: "net.ipv4.icmp_echo_ignore_broadcasts", Group: TunableWarn, Type: Bool01, Default: 1, Description: "no answers to broadcast pings", Requirement: "R-NET-7"},
	{Key: "net.ipv4.tcp_syncookies", Group: TunableWarn, Type: Bool01, Default: 1, Description: "SYN cookies under flood", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.all.use_tempaddr", Group: TunableWarn, Type: Enum, Allowed: []int64{0, 1, 2}, Default: 0, Description: "no temporary addresses on the gateway itself", Requirement: "R-NET-7"},
	{Key: "net.ipv6.conf.default.use_tempaddr", Group: TunableWarn, Type: Enum, Allowed: []int64{0, 1, 2}, Default: 0, Description: "no temporary addresses (new interfaces)", Requirement: "R-NET-7"},
	{Key: "net.netfilter.nf_conntrack_acct", Group: TunableWarn, Type: Bool01, Default: 0, Description: "conntrack accounting: driven by monitor.detail", Requirement: "R-LOG-8"},
	{Key: "net.netfilter.nf_conntrack_timestamp", Group: TunableWarn, Type: Bool01, Default: 0, Description: "conntrack timestamps: driven by monitor.detail", Requirement: "R-LOG-8"},

	// Tunable: performance.
	{Key: "net.core.netdev_max_backlog", Type: Int, Min: 1000, Max: 1000000, Default: 5000, Description: "per-CPU input queue length", Requirement: "R-NET-7"},
	{Key: "net.core.netdev_budget", Type: Int, Min: 300, Max: 10000, Default: 600, Description: "packets per NAPI poll cycle", Requirement: "R-NET-7"},
	{Key: "net.core.netdev_budget_usecs", Type: Int, Min: 2000, Max: 100000, Default: 8000, Description: "microseconds per NAPI poll cycle", Requirement: "R-NET-7"},
	{Key: "net.netfilter.nf_conntrack_max", Type: Int, Min: 1024, Max: 16777216, Default: 262144, Description: "conntrack table size (performance.conntrack_max)", Requirement: "R-VAL-235"},
	{Key: "net.netfilter.nf_conntrack_tcp_timeout_established", Type: Int, Min: 60, Max: 864000, Default: 432000, Description: "seconds an established TCP flow is kept without traffic", Requirement: "R-NET-7"},
	{Key: "net.netfilter.nf_conntrack_udp_timeout", Type: Int, Min: 5, Max: 3600, Default: 30, Description: "seconds an unreplied UDP flow is kept", Requirement: "R-NET-7"},
	{Key: "net.netfilter.nf_conntrack_udp_timeout_stream", Type: Int, Min: 5, Max: 3600, Default: 120, Description: "seconds a bidirectional UDP flow is kept", Requirement: "R-NET-7"},
	{Key: "net.core.rmem_max", Type: Int, Min: 212992, Max: 1073741824, Default: 212992, Description: "maximum receive socket buffer in bytes", Requirement: "R-NET-7"},
	{Key: "net.core.wmem_max", Type: Int, Min: 212992, Max: 1073741824, Default: 212992, Description: "maximum send socket buffer in bytes", Requirement: "R-NET-7"},

	// Tunable per interface: the HA link (docs/dev/design/ha-linklocal.md).
	{Key: "net.ipv6.conf." + IfPlaceholder + ".disable_ipv6", Type: Bool01, Default: 0, Description: "IPv6 on this interface", Requirement: "Q-CFG-4", IfField: "disable"},
	{Key: "net.ipv6.conf." + IfPlaceholder + ".accept_ra", Type: Enum, Allowed: []int64{0, 1, 2}, Default: 0, Description: "router advertisements on this interface (0 off, 1 on unless forwarding, 2 always)", Requirement: "Q-CFG-4", IfField: "accept_ra"},
	{Key: "net.ipv6.conf." + IfPlaceholder + ".forwarding", Type: Bool01, Default: 0, Description: "IPv6 forwarding on this interface", Requirement: "Q-CFG-4", IfField: "forwarding"},
	{Key: "net.ipv6.conf." + IfPlaceholder + ".addr_gen_mode", Type: Int, Min: 0, Max: 3, Default: 0, Description: "link-local address generation (0 EUI-64, 1 none, 2 stable-privacy, 3 random)", Requirement: "Q-CFG-4", IfField: "addr_gen_mode"},
}

// Lookup finds the entry for a key: an exact match, or a per-interface template match (net.ipv6.conf.ha0.accept_ra).
// For a template match it also returns the interface name.
func Lookup(key string) (Entry, string, bool) {
	for _, e := range Catalogue {
		if e.Key == key {
			return e, "", true
		}
	}
	for _, e := range Catalogue {
		if !e.PerInterface() {
			continue
		}
		pre, post, _ := strings.Cut(e.Key, IfPlaceholder)
		if strings.HasPrefix(key, pre) && strings.HasSuffix(key, post) && len(key) > len(pre)+len(post) {
			ifn := key[len(pre) : len(key)-len(post)]
			if !strings.Contains(ifn, ".") {
				return e, ifn, true
			}
		}
	}
	return Entry{}, "", false
}

// Concrete returns the key with the interface name filled in.
func (e Entry) Concrete(ifname string) string {
	return strings.Replace(e.Key, IfPlaceholder, ifname, 1)
}
