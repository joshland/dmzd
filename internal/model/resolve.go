// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/nicfeat"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// ConfigError is the validation error list of a config that does not validate.
type ConfigError struct{ Errors []string }

func (e *ConfigError) Error() string { return strings.Join(e.Errors, "; ") }

type dict = *config.Map

var emptyDict = config.NewMap()

// Resolve validates a loaded document and builds the Model (R-CFG-29 to R-CFG-45). Nothing is built for an invalid document.
func Resolve(doc any) (m *Model, err error) {
	if errs := validate.Validate(doc); len(errs) > 0 {
		return nil, &ConfigError{errs}
	}
	defer func() {
		if p := recover(); p != nil {
			m, err = nil, fmt.Errorf("model: %v", p)
		}
	}()
	doc, _ = validate.ExpandSplit(doc)  // R-SPLIT-1: the slices' VIPs as ha.vip
	doc, _ = validate.ExpandRouted(doc) // lan ipv6.assign becomes the explicit prefix it names (R-V6-13)
	return resolve(doc.(dict)), nil
}

// ---- value helpers: the document is validated, so a failure here is a bug and panics (recovered by Resolve).

func get(d dict, k string) any  { v, _ := d.Get(k); return v }
func has(d dict, k string) bool { _, ok := d.Get(k); return ok }
func getd(d dict, k string, def any) any {
	if v, ok := d.Get(k); ok {
		return v
	}
	return def
}
func truthy(v any) bool { return validate.Truthy(v) }
func str(v any) string  { return validate.Str(v) }

// sub is `d.get(k) or {}` for a mapping.
func sub(d dict, k string) dict {
	if m, ok := get(d, k).(dict); ok && truthy(m) {
		return m
	}
	return emptyDict
}

// items is `d.get(k) or []` as a list (validated lists).
func items(d dict, k string) []any {
	if l, ok := get(d, k).([]any); ok {
		return l
	}
	return nil
}

func i64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case *big.Int:
		return n.Int64()
	}
	panic(fmt.Sprintf("not an integer: %v", v))
}

func optI64(v any) *int64 {
	if v == nil {
		return nil
	}
	n := i64(v)
	return &n
}

func optStr(v any) *string {
	if v == nil {
		return nil
	}
	s := str(v)
	return &s
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ip4(v any) netip.Addr   { return must(validate.ParseIP4(v)) }
func ip6(v any) netip.Addr   { return must(validate.ParseIP6(v)) }
func ipAny(v any) netip.Addr { return must(validate.ParseAddr(v)) }

func optIP4(v any) *netip.Addr {
	if !truthy(v) {
		return nil
	}
	a := ip4(v)
	return &a
}

func iface4(v any) Iface {
	a, n, err := validate.ParseIface4(v)
	if err != nil {
		panic(err)
	}
	return Iface{a, n}
}

func iface6(v any) Iface {
	a, n, err := validate.ParseIface6(v)
	if err != nil {
		panic(err)
	}
	return Iface{a, n}
}

func netAnyFam(v any, strict bool) netip.Prefix {
	ps, e := validate.ParseNetRange(v, strict)
	if e != "" || len(ps) != 1 {
		panic("bad network: " + e)
	}
	return ps[0]
}
func net4(v any, strict bool) netip.Prefix { return must(validate.ParseNet4(v, strict)) }
func mac(v any) string                     { return must(validate.NormMAC(v)) }

func addrs4(l []any) []netip.Addr {
	out := []netip.Addr{}
	for _, x := range l {
		out = append(out, ip4(x))
	}
	return out
}

func ifaces4(l []any) []Iface {
	out := []Iface{}
	for _, x := range l {
		out = append(out, iface4(x))
	}
	return out
}

func strList(v any) []string {
	out := []string{}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, str(x))
		}
	}
	return out
}

// ---- resolve

func resolve(cfg dict) *Model {
	w := get(cfg, "wan").(dict)
	secs := func(d dict) []Iface { return ifaces4(items(d, "secondary")) }

	wan := &Wan{Link: physLink(w, "wan0"), Mode: str(getd(w, "mode", "gateway"))}
	wan.Secondary = secs(w)
	wan.DHCP = pyEqStr(get(w, "address"), "dhcp")
	if !wan.DHCP {
		a := iface4(get(w, "address"))
		wan.Addr = &a
	}
	wan.Gateway = optIP4(get(w, "gateway"))
	wan.Dns = addrs4(items(w, "dns"))
	wan.IPv6 = wan6(get(w, "ipv6"))
	if wan.IPv6 != nil && wan.IPv6.Mode == "tunnel" && !truthy(getd(sub(sub(w, "ipv6"), "tunnel"), "enabled", true)) {
		wan.IPv6, wan.TunnelOff = nil, true // R-HE-7: no tunnel, no protocol-41 rule, no update timer
	}
	wan.DHCPServers = addrs4(items(w, "dhcp_servers"))

	var rawLans []any
	if l, ok := get(cfg, "lan").([]any); ok {
		rawLans = l
	} else {
		rawLans = []any{get(cfg, "lan")}
	}
	lans := make([]*Lan, len(rawLans))
	for i, x := range rawLans {
		lans[i] = resolveLan(x.(dict), secs)
	}
	lan := lans[0]

	var ha *Ha
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		ha = resolveHA(h, wan, lan)
		if ha.Split = resolveSplit(h, lans); ha.Split != nil { // R-SPLIT-1, R-SPLIT-5 (Q-HA-48): preemption by default, after the guard's hold-down
			ha.Preempt = truthy(getd(h, "preempt", true))
		}
		for _, z := range lans[1:] { // R-HA-19: the clients of a zone after the first use its first VIP as router and DNS server
			if v := ha.VipZones[z.Name]; len(v) > 0 {
				z.Vip = &v[0]
			}
		}
	}

	if wan.TunnelOff { // R-HE-7: the prefixes behind a tunnel that is off are not announced
		for _, l := range lans {
			if l.IPv6 != nil {
				l.IPv6.Ra = false
			}
		}
	}

	var bird *Bird
	if b, ok := get(cfg, "bird").(dict); ok && truthy(b) {
		bird = &Bird{RouterID: ip4(get(b, "router_id")), ConfigFile: str(get(b, "config_file")), LocalASN: optI64(get(b, "local_asn"))}
	}

	m := &Model{
		Hostname: str(get(cfg, "hostname")), Prompt: optStrVal(get(cfg, "prompt")), Wan: wan, Lans: lans, Ha: ha, Bird: bird,
		Firewall: resolveFirewall(sub(cfg, "firewall")), Raw: cfg,
		Links: []NetLink{},
	}
	mon := sub(cfg, "monitor")
	m.NflogGroup = i64(getd(mon, "nflog_group", int64(1)))
	m.MonitorDetail = truthy(getd(mon, "detail", false))
	rate := getd(mon, "nflog_rate", int64(100))
	m.NflogRate = optI64(rate)
	m.Performance = resolvePerformance(sub(cfg, "performance"))
	m.Logging = resolveLogging(sub(cfg, "logging"))
	m.LLDP = resolveLLDP(cfg)
	for _, x := range items(cfg, "links") {
		m.Links = append(m.Links, resolveNetlink(x.(dict)))
	}
	m.Namespaces = resolveVPN(cfg)
	if has(cfg, "ipsec") {
		m.Namespaces = resolveIPsec(cfg, m.Namespaces) // R-IPSEC-5
	}
	m.DnsConf = resolveDNS(get(cfg, "dns"), lans)
	m.Admin = resolveAdmin(cfg, ha, lan)
	if len(items(cfg, "routes")) > 0 {
		m.Routes = resolveRoutes(cfg, lans)
	}
	m.Routes = append(m.Routes, relayRoutes(lans)...) // R-DHCP-11
	m.Routing = resolveRouting(cfg, lans)
	m.PD = resolvePD(cfg)
	m.Doctor = resolveDoctor(cfg)
	m.API = resolveAPI(cfg, lans)
	m.DDNS = resolveDDNS(cfg)
	_, m.DDNSOff = ddnsItems(cfg)
	var sres sysctl.Result
	m.Sysctl, sres, _ = validate.Sysctl(cfg)
	m.SysctlWarnings, m.SysctlAlerts = sres.Warnings, sres.Alerts
	m.V2 = schemaAtLeast2(get(cfg, "schema_version")) // R-CFG-68: a later schema is schema 2 with a newer layout of the files
	m.Wan.Shaping, _ = validate.Shaping(cfg)
	m.Wan.Monitor, _ = validate.WanMonitor(cfg)
	if w, _ := get(cfg, "wan").(dict); w != nil {
		m.Wan.SuppressGarp = truthy(get(w, "suppress_garp")) // R-NET-15
	}
	m.Wan.Tier, m.Wan.Check = mwan.WanTier, mwan.DefaultCheck()
	m.Uplinks = resolveUplinks(cfg, m.Wan) // R-MWAN-1
	m.Interfaces = resolveInterfaces(cfg)  // R-NET-17
	if m.V2 {
		m.Time = resolveTime(cfg)
	}
	linkLocalSysctl(m)
	return m
}

func pyEqStr(v any, s string) bool { x, ok := v.(string); return ok && x == s }

// physLink reads the interface naming of wan, lan and ha.interface (R-CFG-29).
func physLink(d dict, def string) Link {
	l := Link{Secondary: []Iface{}}
	if has(d, "link") {
		l.Name = str(get(d, "link"))
	} else {
		l.Name = str(getd(d, "name", def))
	}
	m, _ := get(d, "match").(dict)
	if m == nil {
		m = emptyDict
	}
	if has(m, "mac") {
		l.Mac = mac(get(m, "mac"))
	}
	l.MatchName = optStr(get(m, "name"))
	l.Via = optStr(get(d, "link"))
	l.LLDP = resolveLLDP(d)
	return l
}

// R-CFG-36: LAN values
func resolveLan(l dict, secs func(dict) []Iface) *Lan {
	d := sub(l, "dhcp")
	var rng *IPRange
	if truthy(getd(d, "enabled", true)) && truthy(get(d, "range")) {
		lo, hi, err := validate.ParseRange(get(d, "range"))
		if err != nil {
			panic(err)
		}
		rng = &IPRange{lo, hi}
	}
	dhcp := Dhcp{Enabled: truthy(getd(d, "enabled", true)), Range: rng, LeaseTime: i64(getd(d, "lease_time", int64(3600))), Reservations: []Reservation{}}
	for _, rv := range items(d, "reservations") {
		r := rv.(dict)
		dhcp.Reservations = append(dhcp.Reservations, Reservation{Hostname: optStr(get(r, "hostname")), Mac: mac(get(r, "mac")), IP: ip4(get(r, "ip")),
			Options: optDhcpOptions(r, "options")})
	}
	dhcp.Options = optDhcpOptions(d, "options")
	if ns, ok := get(d, "ntp_servers").([]any); ok {
		dhcp.NtpServers = addrs4(ns)
	}
	for _, rv := range items(d, "relay_subnets") {
		dhcp.RelaySubnets = append(dhcp.RelaySubnets, resolveRelay(rv.(dict)))
	}
	n := sub(l, "dns")
	dns := Dns{
		Enabled: truthy(getd(n, "enabled", true)), Forwarders: addrs4(items(n, "forwarders")),
		QueryLog: truthy(getd(n, "query_log", false)), QueryLogRetain: str(getd(n, "query_log_retain", "14d")),
		Policy: str(getd(n, "policy", "full")), RegisterLeases: truthy(getd(n, "register_leases", false)), AdvertisePeer: truthy(getd(n, "advertise_peer", false)),
	}
	var ifname string
	if has(l, "link") {
		ifname = str(get(l, "link"))
	} else {
		ifname = str(getd(l, "name", "lan0"))
	}
	lan := &Lan{Link: physLink(l, "lan0"), Mode: str(getd(l, "mode", "flat")), Domain: optStr(get(l, "domain")), Dhcp: dhcp, Dns: dns}
	lan.Name = ifname
	a := iface4(get(l, "address"))
	lan.Addr = &a
	lan.Secondary = secs(l)
	lan.IPv6 = lan6(get(l, "ipv6"), dns.Enabled)
	if has(l, "link") {
		lan.Zone = str(getd(l, "name", ifname))
	} else {
		lan.Zone = ifname
	}
	if has(l, "to_wan") {
		b := pyEqStr(get(l, "to_wan"), "allow")
		lan.ToWan = &b
	}
	if has(l, "to_local") {
		lan.ToLocal = strList(get(l, "to_local"))
	}
	lan.NtpOff = !truthy(getd(sub(l, "ntp"), "enabled", true))
	if rd, ok := get(l, "remote_networks").(dict); ok { // R-RTG-15: {allow, deny, learn}
		for _, rv := range items(rd, "allow") {
			lan.Remote = append(lan.Remote, must(netip.ParsePrefix(str(rv))).Masked())
		}
		for _, rv := range items(rd, "deny") {
			lan.RemoteDeny = append(lan.RemoteDeny, must(netip.ParsePrefix(str(rv))).Masked())
		}
		lan.RemoteLearn = str(getd(rd, "learn", ""))
	}
	for _, rv := range items(l, "remote_networks") { // R-NAT-7: validated, canonical IPv4 networks (the list form)
		lan.Remote = append(lan.Remote, must(netip.ParsePrefix(str(rv))).Masked())
	}
	return lan
}

func wan6(v any) *WanV6 {
	d, ok := v.(dict)
	if !ok || !truthy(d) {
		return nil
	}
	switch str(get(d, "mode")) {
	case "static":
		a := iface6(get(d, "address"))
		g := ip6(get(d, "gateway"))
		return &WanV6{Mode: "static", Addr: &a, Gateway: &g}
	case "tunnel":
		t := get(d, "tunnel").(dict)
		var upd *BrokerUpdate
		if u, ok := get(t, "update").(dict); ok && truthy(u) {
			upd = &BrokerUpdate{TunnelID: str(get(u, "tunnel_id")), Username: str(get(u, "username")), PasswordFile: str(get(u, "password_file")),
				URL: str(getd(u, "url", "https://ipv4.tunnelbroker.net/nic/update"))}
		}
		var local *netip.Addr
		if loc := getd(t, "local_ipv4", "auto"); !pyEqStr(loc, "auto") {
			a := ip4(loc)
			local = &a
		}
		return &WanV6{Mode: "tunnel", Tunnel: &Tunnel6{
			Type: str(get(t, "type")), Server: ip4(get(t, "server_ipv4")), Client: iface6(get(t, "client_ipv6")), Server6: ip6(get(t, "server_ipv6")),
			Local: local, MTU: i64(getd(t, "mtu", int64(1480))), TTL: i64(getd(t, "ttl", int64(255))), Update: upd}}
	}
	return &WanV6{Mode: "slaac"}
}

func lan6(v any, dnsOn bool) *LanV6 {
	d, ok := v.(dict)
	if !ok || !truthy(d) {
		return nil
	}
	pre := must(validate.ParseNet6(get(d, "prefix")))
	var addr Iface
	if truthy(get(d, "address")) {
		addr = iface6(get(d, "address"))
	} else {
		a := pre.Addr().Next()
		addr = Iface{a, netip.PrefixFrom(a, 64).Masked()}
	}
	dns := []netip.Addr{}
	switch x := getd(d, "dns", "auto").(type) {
	case string:
		if x == "auto" && dnsOn {
			dns = []netip.Addr{addr.Addr}
		}
	case []any:
		for _, a := range x {
			dns = append(dns, ip6(a))
		}
	}
	return &LanV6{Prefix: pre, Addr: addr, Ra: truthy(getd(d, "ra", true)), Dns: dns}
}

// R-CFG-39: HA values and defaults
func resolveHA(h dict, wan *Wan, lan *Lan) *Ha {
	hi := get(h, "interface").(dict)
	vip := sub(h, "vip")
	l := physLink(hi, "ha0")
	a := iface4(get(hi, "address"))
	l.Addr = &a
	ha := &Ha{
		Role: str(get(h, "role")), Link: l, Peer: ip4(get(h, "peer")),
		VipLan: iface4(get(vip, "lan")), VipSecondary: ifaces4(items(vip, "secondary")),
		Vrid: i64(getd(h, "vrid", int64(10))), SecretFile: str(get(h, "auth_pass_file")), Preempt: truthy(getd(h, "preempt", true)),
	}
	ha.VipZones = map[string][]Iface{}
	if zm, ok := get(vip, "zones").(dict); ok { // R-CFG-54
		for _, k := range zm.Keys() {
			name, _ := k.(string)
			ha.VipZones[name] = ifaces4(items(zm, name))
		}
	}
	if has(h, "peer_lan") {
		ha.PeerLanAddr = ip4(get(h, "peer_lan"))
	}
	ha.LinkMode = resolveHaLink(h)
	if ha.LinkLocal() && true {
		ha.Overlay = newLinkOverlay(ha)
	}
	if has(h, "peer_key") {
		ha.PeerKey = str(get(h, "peer_key"))
	}
	if truthy(get(vip, "wan")) {
		v := iface4(get(vip, "wan"))
		ha.VipWan = &v
	}
	hw := sub(h, "wan")
	if get(hw, "shared") == true {
		tb := sub(h, "takeback")
		s := &SharedWan{
			PeerLan: ip4(get(h, "peer_lan")), Witness: optIP4(get(h, "witness")),
			UnderlayGateway: optIP4(get(hw, "underlay_gateway")),
			UnderlayRoutes:  []netip.Prefix{},
			TakebackMode:    str(getd(tb, "mode", "delay")), TakebackDelay: i64(getd(tb, "delay", int64(300))),
			TakebackWindow: optStr(get(tb, "window")), TakebackMax: i64(getd(tb, "max", int64(3))), TakebackPeriod: i64(getd(tb, "period", int64(3600))),
			SyncPort: i64(getd(h, "sync_port", int64(7307))), SyncKeyFile: str(get(h, "sync_key_file")),
		}
		if truthy(get(hw, "mac")) {
			s.Mac = mac(get(hw, "mac"))
		} else {
			s.Mac = fmt.Sprintf("02:dd:7a:00:%02x:01", ha.Vrid)
		}
		if u := get(hw, "underlay_name"); truthy(u) {
			s.Underlay = str(u)
		} else {
			s.Underlay = wan.Name + "p"
		}
		if truthy(get(hw, "underlay_address")) {
			u := iface4(get(hw, "underlay_address"))
			s.UnderlayAddr = &u
		}
		for _, r := range items(hw, "underlay_routes") {
			s.UnderlayRoutes = append(s.UnderlayRoutes, net4(r, true))
		}
		ha.Shared = s
		ha.SyncPort, ha.SyncKeyFile = s.SyncPort, s.SyncKeyFile
	} else {
		ha.SyncPort = i64(getd(h, "sync_port", int64(7307))) // Q-HA-18: a VIP pair has the sync key too (schema 2)
		if truthy(get(h, "sync_key_file")) {
			ha.SyncKeyFile = str(get(h, "sync_key_file"))
		}
	}
	ha.Damping = resolveHaDamping(h)
	if has(h, "witness_lease") { // R-SW-29
		wl := sub(h, "witness_lease")
		a, _ := netip.ParseAddr(str(get(wl, "address")))
		ha.WitnessLease = &WitnessLease{Addr: a, Port: i64(getd(wl, "port", int64(DefaultWitnessPort))), KeyFile: str(getd(wl, "key_file", DefaultWitnessKeyFile)),
			OnUnreachable: str(getd(wl, "on_unreachable", "block")), RevertAfter: 10 * time.Minute}
		if d, err := time.ParseDuration(str(get(wl, "revert_after"))); err == nil && has(wl, "revert_after") {
			ha.WitnessLease.RevertAfter = d
		}
	}
	if f, ok := get(sub(h, "wan_check"), "fall").(int64); ok { // Q-HA-34
		ha.WanCheckFall = &f
	}
	lan.Vip = &ha.VipLan
	if wan.IPv6 != nil && wan.IPv6.Mode == "tunnel" && wan.IPv6.Tunnel.Local == nil && ha.VipWan != nil {
		a := ha.VipWan.Addr
		wan.IPv6.Tunnel.Local = &a // the tunnel terminates on whichever node holds the shared WAN address
	}
	if truthy(get(vip, "lan6")) && lan.IPv6 != nil {
		v := iface6(get(vip, "lan6"))
		lan.IPv6.Vip = &v
		for i, x := range lan.IPv6.Dns {
			if x == lan.IPv6.Addr.Addr {
				lan.IPv6.Dns[i] = v.Addr // the clients' DNS server is the shared address, not this node's own
			}
		}
	}
	return ha
}

// portRanges is _port_ranges: integers become (p, p), "lo-hi" strings a pair.
func portRanges(v any) [][2]int64 {
	out := [][2]int64{}
	l, _ := v.([]any)
	for _, x := range l {
		switch n := x.(type) {
		case int64:
			out = append(out, [2]int64{n, n})
		default:
			a, b, _ := strings.Cut(str(x), "-")
			lo, _ := new(big.Int).SetString(a, 10)
			hi, _ := new(big.Int).SetString(b, 10)
			out = append(out, [2]int64{lo.Int64(), hi.Int64()})
		}
	}
	return out
}

func resolveFirewall(f dict) Firewall {
	fw := Firewall{
		LanToWan:     pyEqStr(getd(f, "lan_to_wan", "allow"), "allow"),
		WanToLocal:   []string{"icmp"},
		LanToLocal:   []string{"ssh", "dhcp", "dns", "icmp"},
		PortForwards: []PortForward{}, Snat: []SnatPin{}, Zones: []ZoneRule{}, Inbound: []Pinhole{},
		AllowLockout: truthy(getd(f, "allow_lockout", false)), HoldStrict: truthy(getd(f, "hold_strict", false)),
		HoldSSH: str(getd(f, "hold_ssh", "lan")), BetweenZones: str(getd(f, "between_zones", "deny")),
	}
	// A null list crashes the formula's resolve (list(None)); Q-CFG-2 makes null an error everywhere, so until then it reads as absent.
	if get(f, "wan_to_local") != nil {
		fw.WanToLocal = strList(get(f, "wan_to_local"))
	}
	if get(f, "lan_to_local") != nil {
		fw.LanToLocal = strList(get(f, "lan_to_local"))
	}
	for _, xv := range items(f, "local_ports") { // R-FW-41
		x := xv.(dict)
		lo, hi, _ := validate.ForwardPorts(get(x, "port"))
		fw.LocalPorts = append(fw.LocalPorts, LocalPort{Proto: str(get(x, "proto")), Port: lo, PortHi: hi, From: natPrefixes(get(x, "from")),
			Zones: strList(get(x, "zones")), Comment: str(getd(x, "comment", ""))})
	}
	for _, ev := range items(f, "publish") { // R-FW-47
		e := ev.(dict)
		pb := Publish{WanIP: ip4(get(e, "wan_ip")), Ports: []int64{443}}
		if has(e, "ports") {
			pb.Ports = nil
			for _, p := range items(e, "ports") {
				pb.Ports = append(pb.Ports, i64(p))
			}
		}
		for _, hv := range items(e, "hosts") {
			h := hv.(dict)
			ph := PublishHost{Name: strings.ToLower(str(get(h, "name"))), To: ip4(get(h, "to")), ToPort: i64(getd(h, "to_port", int64(443))), ProxyProtocol: truthy(get(h, "proxy_protocol"))}
			if has(h, "acme_port") {
				ph.AcmePort = i64(get(h, "acme_port"))
			}
			pb.Hosts = append(pb.Hosts, ph)
		}
		fw.Publish = append(fw.Publish, pb)
	}
	for _, xv := range items(f, "port_forwards") {
		x := xv.(dict)
		lo, hi, _ := validate.ForwardPorts(get(x, "port"))
		pf := PortForward{Proto: str(get(x, "proto")), Port: lo, PortHi: hi, To: ip4(get(x, "to")), WanIP: optIP4(get(x, "wan_ip"))}
		pf.ToPort = lo
		if hi == 0 {
			pf.ToPort = i64(getd(x, "to_port", get(x, "port")))
		}
		pf.From = natPrefixes(get(x, "from"))
		fw.PortForwards = append(fw.PortForwards, pf)
	}
	for _, xv := range items(f, "snat") {
		x := xv.(dict)
		srcs, perr := validate.ParseNet4Range(get(x, "from"), true)
		if perr != "" {
			panic(perr)
		}
		var to *netip.Prefix
		if get(x, "to") != nil {
			ps, _ := validate.ParseNet4Range(get(x, "to"), true)
			p := ps[0]
			to = &p
		}
		static := truthy(getd(x, "static_ports", false))
		var ports [][2]int64
		if static && get(x, "ports") != nil {
			ports = portRanges(get(x, "ports"))
		}
		for _, src := range srcs {
			fw.Snat = append(fw.Snat, SnatPin{Src: src, WanIP: ip4(get(x, "wan_ip")), To: to, Static: static, Ports: ports})
		}
	}
	for _, xv := range items(f, "nat") { // R-NAT-11
		x := xv.(dict)
		nr := NatRule{From: str(get(x, "from")), Action: str(get(x, "action")), Address: optIP4(get(x, "address"))}
		fw.Nat = append(fw.Nat, nr)
	}
	for _, xv := range items(f, "zones") {
		x := xv.(dict)
		fw.Zones = append(fw.Zones, ZoneRule{str(get(x, "from")), str(get(x, "to")), str(get(x, "action"))})
	}
	for _, xv := range items(f, "inbound") {
		x := xv.(dict)
		fw.Inbound = append(fw.Inbound, Pinhole{To: ip6(get(x, "to")), Proto: str(get(x, "proto")), Ports: portRanges(get(x, "ports")), Src: str(getd(x, "from", "wan"))})
	}
	resolveFwRules(f, &fw) // R-FW-52 to R-FW-54
	return fw
}

// R-CFG-43: performance values and defaults
func resolvePerformance(d dict) Performance {
	return Performance{
		Flowtable: truthy(getd(d, "flowtable", false)), RuleCounters: truthy(getd(d, "rule_counters", true)), TunnelCounters: truthy(getd(d, "tunnel_counters", false)),
		ConntrackMax: optI64(getd(d, "conntrack_max", int64(262144))), Queues: optI64(get(d, "queues")), NIC: resolveNIC(get(d, "nic")),
	}
}

// resolveNIC is a `nic:` block (Q-LINK-5, R-NET-16), or nil when there is none; validation has checked its keys and types.
func resolveNIC(v any) *NIC {
	d, ok := v.(dict)
	if !ok {
		return nil
	}
	n := &NIC{Set: map[string]bool{}}
	for _, f := range nicfeat.List {
		if b, ok := get(d, f.Key).(bool); ok {
			n.Set[f.Key] = b
		}
	}
	if r, ok := get(d, "ring").(dict); ok {
		n.RingRX, n.RingTX = optI64(get(r, "rx")), optI64(get(r, "tx"))
	}
	return n
}

func resolveNetlink(d dict) NetLink {
	var kind string
	if has(d, "kind") {
		kind = str(get(d, "kind"))
	} else {
		kind = "ethernet"
	}
	mm, _ := get(d, "match").(dict)
	if mm == nil || !truthy(mm) {
		mm = emptyDict
	}
	nl := NetLink{Name: str(get(d, "name")), Kind: kind, MTU: optI64(get(d, "mtu")), MatchName: optStr(get(mm, "name")), Members: []Member{}, NIC: resolveNIC(get(d, "nic"))}
	if has(mm, "mac") {
		nl.Mac = mac(get(mm, "mac"))
	}
	switch kind {
	case "vlan":
		nl.Parent, nl.Vid = optStr(get(d, "parent")), optI64(get(d, "id"))
	case "bond", "bridge":
		for _, e := range items(d, "members") {
			nl.Members = append(nl.Members, resolveMember(e))
		}
		if kind == "bond" {
			nl.Mode = optStr(getd(d, "mode", "802.3ad"))
			nl.LacpRate, nl.Hash = optStr(get(d, "lacp_rate")), optStr(get(d, "hash"))
			nl.Miimon, nl.Primary = optI64(getd(d, "miimon", int64(100))), optStr(get(d, "primary"))
		} else {
			nl.Stp, nl.VlanFiltering = truthy(getd(d, "stp", false)), truthy(getd(d, "vlan_filtering", false))
		}
	}
	return nl
}

func resolveMember(e any) Member {
	var d dict
	if s, ok := e.(string); ok {
		d = config.NewMap()
		d.Set("link", s)
	} else {
		d = e.(dict)
	}
	mm := sub(d, "match")
	m := Member{Link: optStr(get(d, "link")), MatchName: optStr(get(mm, "name")), Pvid: optI64(get(d, "pvid")), Vlans: []int64{}, Untagged: []int64{}}
	if has(mm, "mac") {
		m.Mac = mac(get(mm, "mac"))
	}
	for _, v := range items(d, "vlans") {
		m.Vlans = append(m.Vlans, i64(v))
	}
	for _, v := range items(d, "untagged") {
		m.Untagged = append(m.Untagged, i64(v))
	}
	return m
}

func resolveRules(l []any, field string, tunnelNames map[string]bool) []Rule {
	out := []Rule{}
	for _, rv := range l {
		r := rv.(dict)
		t := str(get(r, field))
		rule := Rule{Action: str(get(r, "action")), Proto: optStr(get(r, "proto")), Ports: portRanges(get(r, "ports"))}
		switch {
		case t == "lan":
			rule.Kind = "lan"
		case t == "internet":
			rule.Kind = "internet"
		case tunnelNames[t]:
			rule.Kind, rule.Value = "tunnel", t
		default:
			nets, perr := validate.ParseNetRange(t, false) // a range is one rule per CIDR, in place (first match keeps its position)
			if perr != "" {
				panic(perr)
			}
			for _, n := range nets {
				rule.Kind, rule.Value = "net", n
				out = append(out, rule)
			}
			continue
		}
		out = append(out, rule)
	}
	return out
}

func resolvePolicy(v any, tunnelNames map[string]bool) *Policy {
	d, ok := v.(dict)
	if !ok {
		return nil
	}
	inb := sub(d, "inbound")
	return &Policy{
		Default: str(getd(d, "default", "deny")), Rules: resolveRules(items(d, "rules"), "to", tunnelNames),
		InboundDefault: str(getd(inb, "default", "deny")), InboundRules: resolveRules(items(inb, "rules"), "from", tunnelNames),
		EgressIP: optIP4(get(d, "egress_ip")), InternetAllowPrivate: truthy(getd(d, "internet_allow_private", false)),
	}
}

func emptyPolicy() Policy {
	return Policy{Default: "deny", Rules: []Rule{}, InboundDefault: "deny", InboundRules: []Rule{}}
}

// R-VPN-1, R-VPN-4: groups, namespaces, isolated tunnels; clients and sites
func resolveVPN(cfg dict) []*Namespace {
	out := []*Namespace{}
	vpn, _ := get(cfg, "vpn").(dict)
	if vpn == nil {
		return out
	}
	tunnelNames := map[string]bool{}
	for _, k := range vpn.Keys() {
		nsd, _ := vpn.Get(k)
		for _, t := range items(nsd.(dict), "tunnels") {
			tunnelNames[str(get(t.(dict), "name"))] = true
		}
	}
	for _, k := range vpn.Keys() {
		group := str(k)
		nsdv, _ := vpn.Get(k)
		nsd := nsdv.(dict)
		var shared *Namespace
		for _, tv := range items(nsd, "tunnels") {
			t := tv.(dict)
			iso := truthy(getd(t, "isolate", false))
			var ns *Namespace
			if iso {
				ns = &Namespace{Name: group + "-" + str(get(t, "name")), Group: group, Transit: net4(get(t, "transit"), true), Isolated: true, Tunnels: []*Tunnel{}}
				out = append(out, ns)
			} else {
				if shared == nil {
					shared = &Namespace{Name: group, Group: group, Transit: net4(get(nsd, "transit"), true), Tunnels: []*Tunnel{}}
					out = append(out, shared)
				}
				ns = shared
			}
			pol := resolvePolicy(get(t, "policy"), tunnelNames)
			if pol == nil {
				p := emptyPolicy()
				pol = &p
			}
			tun := &Tunnel{
				Name: str(get(t, "name")), Namespace: ns.Name, Group: group, ListenPort: i64(get(t, "listen_port")),
				Addr: iface4(get(t, "address")), Endpoint: optStr(get(t, "endpoint")), Dns: addrs4(items(t, "dns")),
				ClientIsolation: truthy(getd(t, "client_isolation", true)), Isolated: iso, Policy: *pol, Peers: []*Peer{},
			}
			for _, pv := range items(t, "peers") {
				p := pv.(dict)
				peer := &Peer{
					Name: str(get(p, "name")), IP: optIP4(get(p, "ip")), PublicKey: str(get(p, "public_key")), Endpoint: optStr(get(p, "endpoint")),
					Prefixes: []netip.Prefix{}, Routing: str(getd(p, "routing", "static")), BgpASN: optI64(get(p, "bgp_asn")),
					Policy: resolvePolicy(get(p, "policy"), tunnelNames), Tunnel: tun.Name,
				}
				for _, x := range items(p, "remote_prefixes") {
					peer.Prefixes = append(peer.Prefixes, netAnyFam(x, true))
				}
				if v := optI64(get(p, "bgp_max_prefixes")); v != nil {
					peer.BgpMaxPrefixes = *v
				}
				if truthy(get(p, "bgp_source")) {
					peer.BgpSource = ip4(get(p, "bgp_source"))
				} else {
					peer.BgpSource = ns.HostIP()
				}
				tun.Peers = append(tun.Peers, peer)
			}
			ns.Tunnels = append(ns.Tunnels, tun)
		}
		if !truthy(get(nsd, "tunnels")) {
			out = append(out, &Namespace{Name: group, Group: group, Transit: net4(get(nsd, "transit"), true), Tunnels: []*Tunnel{}})
		}
	}
	return out
}

func fqdn(v any) string { return strings.ToLower(strings.TrimRight(str(v), ".")) + "." }

// R-CFG-41: DNS values
func resolveDNS(v any, lans []*Lan) DnsConf {
	d, _ := v.(dict)
	if d == nil {
		d = emptyDict
	}
	up := sub(d, "upstream")
	ov := sub(d, "overrides")
	conf := DnsConf{Servers: []netip.Addr{}, Hosts: []HostOverride{}, Zones: []ZoneOverride{}, Mode: str(getd(up, "mode", "recurse"))}
	for _, s := range items(up, "servers") {
		conf.Servers = append(conf.Servers, ipAny(s))
	}
	if !has(d, "upstream") {
		for _, l := range lans {
			if l.Dns.Enabled && len(l.Dns.Forwarders) > 0 {
				conf.Servers, conf.Mode = append([]netip.Addr{}, l.Dns.Forwarders...), "forward"
				break
			}
		}
	}
	for _, v := range items(d, "deny_names") {
		conf.DenyNames = append(conf.DenyNames, strings.ToLower(str(v)))
	}
	for _, hv := range items(ov, "hosts") {
		h := hv.(dict)
		var a []any
		if l, ok := get(h, "address").([]any); ok {
			a = l
		} else {
			a = []any{get(h, "address")}
		}
		ho := HostOverride{Name: fqdn(get(h, "name")), Addrs: []netip.Addr{}, Only: strList(getOrNil(h, "only"))}
		for _, x := range a {
			ho.Addrs = append(ho.Addrs, ipAny(x))
		}
		conf.Hosts = append(conf.Hosts, ho)
	}
	for _, zv := range items(ov, "zones") {
		z := zv.(dict)
		zo := ZoneOverride{Zone: fqdn(get(z, "zone")), Forward: []netip.Addr{}, Via: optStr(get(z, "via")), Action: optStr(get(z, "action")),
			Only: strList(getOrNil(z, "only")), OnFailure: str(getd(z, "on_failure", "servfail"))}
		for _, x := range items(z, "forward") {
			zo.Forward = append(zo.Forward, ipAny(x))
		}
		if truthy(get(z, "address")) {
			a := ipAny(get(z, "address"))
			zo.Address = &a
		}
		if truthy(get(z, "source")) {
			a := ipAny(get(z, "source"))
			zo.Source = &a
		}
		conf.Zones = append(conf.Zones, zo)
	}
	conf.Dnssec = pyEqStr(getd(up, "dnssec", "validate"), "validate")
	conf.Retain = optStr(get(sub(d, "log"), "retain"))
	return conf
}

func getOrNil(d dict, k string) any {
	if !truthy(get(d, k)) {
		return nil
	}
	return get(d, k)
}

func schemaAtLeast2(v any) bool { x, ok := v.(int64); return ok && x >= 2 }

// resolveHaLink reads ha.link (Q-HA-9). Every HA pair uses the IPv6 link-local transport (Q-HA-22, R-SW-44), so the result is never nil and its
// mode is "linklocal": the `v4` mode is gone, and an absent ha.link is the link-local default.
func resolveHaLink(h dict) *HaLink {
	l := &HaLink{Mode: "linklocal"}
	d, ok := get(h, "link").(dict)
	if !ok {
		return l
	}
	if has(d, "kind") {
		l.Kind = str(get(d, "kind"))
	}
	if n, ok := get(d, "vlan").(int64); ok {
		l.Vlan = n
	}
	// R-SW-37: ha.link (schema 2)
	for _, x := range items(d, "heartbeat_interfaces") {
		l.HeartbeatInterfaces = append(l.HeartbeatInterfaces, str(x))
	}
	return l
}

// linkLocalSysctl adds the automatic per-interface settings of the link-local HA link to the effective sysctl section (Q-HA-9, sysctl-schema.md rule 4):
// IPv6 on, no RA, no forwarding, EUI-64 addresses (a cloned machine-id would give both nodes the same stable-privacy address). A value the admin set wins.
func linkLocalSysctl(m *Model) {
	if !m.Ha.LinkLocal() {
		return
	}
	s := sysctl.Section{}
	if m.Sysctl != nil {
		s = *m.Sysctl
	}
	ifs := make(map[string]sysctl.InterfaceSection, len(s.Interfaces)+1)
	for k, v := range s.Interfaces {
		ifs[k] = v
	}
	zero, off := int64(0), false
	partial := map[string]bool{}
	for k, v := range s.Partial {
		partial[k] = v
	}
	// apply sets one interface's keys; full is the dedicated HA link (no RA, no forwarding, EUI-64), otherwise only IPv6 itself is switched on:
	// a heartbeat interface is usually the LAN, where forwarding and RA must stay as configured (phase L run 96: no link-local address on ens19).
	apply := func(name string, full bool) {
		is := ifs[name]
		var v6 sysctl.IPv6
		if is.IPv6 != nil {
			v6 = *is.IPv6
		}
		set := func(field string, have bool, f func()) {
			if have {
				return
			}
			f()
			m.SysctlAuto = append(m.SysctlAuto, "net.ipv6.conf."+name+"."+field)
		}
		set("disable_ipv6", v6.Disable != nil, func() { v6.Disable = &off })
		if full {
			set("accept_ra", v6.AcceptRA != nil, func() { v6.AcceptRA = &zero })
			set("forwarding", v6.Forwarding != nil, func() { v6.Forwarding = &zero })
			set("addr_gen_mode", v6.AddrGenMode != nil, func() { v6.AddrGenMode = &zero })
		}
		is.IPv6 = &v6
		ifs[name] = is
	}
	apply(m.Ha.Link.Name, true)
	for _, n := range m.Ha.LinkMode.HeartbeatInterfaces {
		if n != m.Ha.Link.Name {
			apply(n, false)
			if _, listed := s.Interfaces[n]; !listed { // an interface the admin lists keeps the catalogue defaults for its other keys
				partial[n] = true
			}
		}
	}
	s.Interfaces = ifs
	s.Partial = partial
	m.Sysctl = &s
}

// natPrefixes reads a schema v2 `from` list of IPv4 CIDRs (R-NAT-1); nil when absent. The document is validated first.
func natPrefixes(v any) []netip.Prefix {
	l, _ := v.([]any)
	var out []netip.Prefix
	for _, x := range l {
		ps, _ := validate.ParseNet4Range(x, true)
		out = append(out, ps...)
	}
	return out
}

// resolveTime reads the schema v2 `time` section (R-TIME-2); the document is validated first. An empty or absent list is the default list.
func resolveTime(cfg dict) *TimeConf {
	t := &TimeConf{}
	if v, ok := get(sub(cfg, "time"), "tz").(string); ok { // R-HA-58
		t.TZ = v
	}
	for _, x := range items(sub(cfg, "time"), "servers") {
		switch v := x.(type) {
		case string:
			t.Servers = append(t.Servers, TimeSource{Host: v})
		case dict:
			t.Servers = append(t.Servers, TimeSource{Host: str(get(v, "host")), Pool: truthy(get(v, "pool")), NTS: truthy(get(v, "nts"))})
		}
	}
	if len(t.Servers) == 0 {
		t.Servers = DefaultTimeServers()
	} else {
		t.Custom = true
	}
	return t
}

// strOrEmpty is str, with "" for an absent key (str renders nil as Python's "None").
func strOrEmpty(v any) string {
	if v == nil {
		return ""
	}
	return str(v)
}

// resolveLLDP reads the `lldp` mapping of a document or of a link (R-LINK-14); nil when absent. The document is already validated.
func resolveLLDP(d dict) *LLDP {
	x, ok := get(d, "lldp").(dict)
	if !ok {
		return nil
	}
	out := &LLDP{}
	if has(x, "enabled") {
		b := truthy(get(x, "enabled"))
		out.Enabled = &b
	}
	if has(x, "advertise") {
		b := truthy(get(x, "advertise"))
		out.Advertise = &b
	}
	return out
}

// resolveLogging builds the typed logging section (R-LOG-13); nil when it is absent or empty. The document is already validated.
func resolveLogging(lg dict) *Logging {
	if !truthy(lg) {
		return nil
	}
	out := &Logging{JournalRAM: truthy(get(sub(lg, "journal"), "ram")), Storage: strOrEmpty(get(lg, "storage"))}
	if lk := sub(sub(lg, "ship"), "loki"); truthy(lk) {
		l := &LokiShip{URL: str(get(lk, "url")), CredentialsFile: strOrEmpty(get(lk, "credentials_file")), Tenant: strOrEmpty(get(lk, "tenant"))}
		if b := optI64(get(lk, "buffer_mb")); b != nil {
			l.BufferMB = *b
		}
		if lm, ok := get(lk, "labels").(dict); ok && truthy(lm) {
			l.Labels = map[string]string{}
			for _, k := range lm.Keys() {
				l.Labels[str(k)] = str(get(lm, str(k)))
			}
		}
		out.Loki = l
	}
	return out
}

func optStrVal(v any) string { s, _ := v.(string); return s }
