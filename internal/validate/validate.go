// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"net/netip"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Key sets of the section checks (R-VAL-6).
var keySets = map[string][]string{
	"ipsec": {"tunnels"},
	// R-CFG-6: the top-level keys
	"": {"hostname", "prompt", "links", "wan", "lan", "ha", "bird", "firewall", "monitor", "performance", "vpn", "dns", "schema_version", "admin", "ipv6_pd", "sysctl", "routes", "uplinks", "interfaces", "routing", "doctor", "time", "api", "ddns", "logging", "lldp", "ipsec", "sync"},
	// R-CFG-9: wan
	"wan": {"match", "link", "name", "mode", "address", "network", "gateway", "dns", "secondary", "ipv6", "dhcp_servers", "shaping", "lldp", "monitor", "suppress_garp", "tier", "check"},
	// R-CFG-13: a LAN entry
	"lan": {"match", "link", "name", "mode", "address", "network", "domain", "dhcp", "dns", "secondary", "to_wan", "to_local", "ipv6", "ntp", "remote_networks", "lldp"},
	// R-CFG-10: wan.ipv6
	"wan.ipv6": {"mode", "address", "gateway", "tunnel"},
	// R-CFG-11: wan.ipv6.tunnel
	"wan.ipv6.tunnel":        {"enabled", "type", "server_ipv4", "client_ipv6", "server_ipv6", "local_ipv4", "mtu", "ttl", "update", "routed"},
	"wan.ipv6.tunnel.update": {"tunnel_id", "username", "password_file", "url"},
	// R-CFG-16: lan.ipv6
	"lan.ipv6": {"prefix", "address", "ra", "dns"},
	// R-CFG-14: lan.dhcp
	"lan.dhcp": {"enabled", "range", "lease_time", "reservations", "ntp_servers", "relay_subnets", "options"},
	"lan.ntp":  {"enabled"},
	// R-CFG-15: lan.dns
	"lan.dns": {"enabled", "forwarders", "query_log", "query_log_retain", "policy", "register_leases", "advertise_peer"},
	// R-CFG-17: ha
	"ha":      {"enabled", "role", "interface", "peer", "vip", "vrid", "auth_pass_file", "preempt", "wan", "peer_lan", "witness", "takeback", "sync_port", "sync_key_file", "link", "peer_key", "damping", "wan_check", "witness_lease", "mode", "slices"},
	"ha.link": {"mode", "kind", "vlan", "heartbeat_interfaces", "overlay"},
	// R-CFG-19: ha.wan and ha.takeback
	"ha.wan":       {"shared", "mac", "underlay_name", "underlay_address", "underlay_gateway", "underlay_routes"},
	"ha.takeback":  {"mode", "delay", "window", "max", "period"},
	"ha.interface": {"match", "link", "name", "address", "lldp"},
	// R-CFG-18: ha.vip
	"ha.vip": {"wan", "lan", "lan6", "secondary", "zones"},
	// R-CFG-23: monitor
	"monitor": {"nflog_group", "detail", "nflog_rate"},
	// R-CFG-24: performance
	"performance": {"flowtable", "rule_counters", "tunnel_counters", "conntrack_max", "queues", "nic"},
	// R-CFG-20: bird
	"bird": {"router_id", "config_file", "local_asn"},
	// R-CFG-21: firewall
	"firewall": {"lan_to_wan", "wan_to_local", "lan_to_local", "port_forwards", "snat", "allow_lockout", "zones", "inbound", "hold_ssh", "hold_strict", "between_zones", "local_ports", "nat", "publish", "aliases", "groups", "rules"},
}

// R-CFG-8: a match mapping has mac and/or name
var matchKeys = []string{"mac", "name"}

func inKeys(allowed []string, k any) bool {
	s, ok := k.(string)
	if !ok {
		return false
	}
	for _, a := range allowed {
		if a == s {
			return true
		}
	}
	return false
}

// claim is a subnet claim of the overlap check (R-VAL-338).
type claim struct {
	label string
	net   netip.Prefix
}

// Validate returns the error list of R-VAL-1 for a loaded document; empty means valid. It never fails with an internal
// error on odd input (R-VAL-16): a value the formula crashes on yields an error.
// R-VAL-7, R-VAL-8, R-VAL-9: the order of the error list
func Validate(doc any) (errs []string) {
	defer func() {
		if p := recover(); p != nil {
			errs = append(errs, fmt.Sprintf("config: unsupported value (%v)", p))
		}
	}()
	if _, isMap := doc.(dict); !isMap {
		return []string{"config must be a YAML mapping"}
	}
	if errs := checkText(doc); len(errs) > 0 { // R-SEC-56: before anything reads the text
		return errs
	}
	var splitErrs []string
	if doc, splitErrs = ExpandSplit(doc); len(splitErrs) > 0 { // R-SPLIT-1 to R-SPLIT-4: ha.slices, validated and desugared into ha.vip
		return splitErrs
	}
	var routedErrs []string
	doc, routedErrs = ExpandRouted(doc) // R-VAL-445 to R-VAL-448: assign becomes the explicit prefix it names
	defer func() {
		if len(routedErrs) > 0 {
			errs = append(append([]string{}, routedErrs...), errs...)
		}
	}()
	cfg := doc.(dict)
	if _, multi := cfg.Get("lan"); multi {
		if l, ok := get(cfg, "lan").([]any); ok {
			errs = validateMulti(cfg, l)
			errs = append(append(append(errs, checkLLDP(cfg)...), checkDoctor(cfg)...), append(checkAPI(cfg), checkDDNS(cfg)...)...)
			errs = append(append(append(errs, checkTime(cfg)...), checkRelaySubnets(cfg)...), append(checkRemoteNetworks(cfg), checkHAZones(cfg)...)...)
			errs = append(append(append(append(append(append(append(append(append(append(errs, checkDNS(cfg)...), checkAdmin(cfg)...), checkPD(cfg)...), checkSysctl(cfg)...), checkShaping(cfg)...), checkWanMonitor(cfg)...), checkIPsec(cfg)...), checkHALink(cfg)...), checkRoutes(cfg)...), checkRouting(cfg)...)
			errs = append(append(append(errs, checkUplinks(cfg)...), checkInterfaces(cfg)...), checkRules(cfg)...) // R-MWAN-1, R-NET-17, R-FW-54
			return append(errs, checkSyncBlock(cfg)...)
		}
	}
	r := &run{cfg: cfg}
	errs = r.validate()
	errs = append(append(append(errs, checkLLDP(cfg)...), checkDoctor(cfg)...), append(checkAPI(cfg), checkDDNS(cfg)...)...)
	errs = append(append(append(errs, checkTime(cfg)...), checkRelaySubnets(cfg)...), append(checkRemoteNetworks(cfg), checkHAZones(cfg)...)...)
	errs = append(append(append(append(append(append(append(append(append(append(errs, checkDNS(cfg)...), checkAdmin(cfg)...), checkPD(cfg)...), checkSysctl(cfg)...), checkShaping(cfg)...), checkWanMonitor(cfg)...), checkIPsec(cfg)...), checkHALink(cfg)...), checkRoutes(cfg)...), checkRouting(cfg)...)
	errs = append(append(append(errs, checkUplinks(cfg)...), checkInterfaces(cfg)...), checkRules(cfg)...) // R-MWAN-1, R-NET-17, R-FW-54
	errs = append(errs, checkSyncBlock(cfg)...)
	if len(errs) == 0 {
		errs = append(errs, r.checkHASchema()...)
	}
	return errs
}

// run is one execution of the single-LAN validation (_validate).
type run struct {
	errs []string
	cfg  dict

	// the multi-LAN additions (4.3)
	extraLanNets []claim
	zones        []string
	zonesSet     bool
	extraLanV6   []claim
	allLans      []any // every lan entry of a multi-zone document, for the checks that need all zones (R-FW-41)

	// state shared by the parts
	declared     *links
	via          []viaRef
	nets         []claim // zone -> network: wan, lan, ha, underlay
	claims       []claim
	lanNets      []netip.Prefix
	wanIPs       map[netip.Addr]bool
	sharedWanIPs map[netip.Addr]bool
	haOn         bool
	wanAddr      *iface
	lanAddr      *iface
	vipLan       *iface
	vipWan       *iface
	haAddr       *iface
	wan, lan, ha dict
	wanName      string
	lanName      string
	haName       string
	wanMode      any
	wanDHCP      bool
	vpnBird      bool
	lanDNS, dhcp dict
	lanDomain    any
	lanDHCPOn    any
	haShared     bool
	underRaw     any
}

type viaRef struct{ path, ref string }

func (r *run) err(path, text string) { r.errs = append(r.errs, path+": "+text) }
func (r *run) raw(s string)          { r.errs = append(r.errs, s) }

func chk[T any](r *run, path string, res result[T]) (T, bool) {
	if res.err != "" {
		r.err(path, res.err)
		var zero T
		return zero, false
	}
	return res.v, true
}

// chkp is `x = check(...)` for an interface-valued parser: nil when it failed.
func chkIface(r *run, path string, res result[iface]) *iface {
	v, ok := chk(r, path, res)
	if !ok {
		return nil
	}
	return &v
}

// section is the section check of R-VAL-6: the value as a mapping (or empty), with R-VAL-18 and R-VAL-19 emitted.
func (r *run) section(path string, v any) dict {
	if v == nil {
		return emptyDict
	}
	d, ok := v.(dict)
	if !ok {
		p := path
		if p == "" {
			p = "config"
		}
		r.err(p, "must be a mapping")
		return emptyDict
	}
	allowed, known := keySets[path]
	for _, k := range d.Keys() {
		if known && !inKeys(allowed, k) {
			r.unknownKey(path, k)
		}
	}
	return d
}

// R-CFG-5: an unknown key is <path>.<key>: unknown key
func (r *run) unknownKey(path string, k any) {
	if path == "" {
		r.err(pystr(k), "unknown key")
		return
	}
	r.err(path+"."+pystr(k), unknownText(path, k))
}

// unknown is _unknown: one error per key not in allowed.
func (r *run) unknown(path string, d dict, allowed []string) {
	for _, k := range d.Keys() {
		if !inKeys(allowed, k) {
			r.err(path+"."+pystr(k), unknownText(path, k))
		}
	}
}

// unknownText is "unknown key", with where the key belongs when it is a key of the zone written inside one of the zone's sections (R-VAL-451;
// owner, 2026-11-24: "hopefully the next version will give a clear error about remote_networks in the wrong place").
func unknownText(path string, k any) string {
	if i := strings.LastIndex(path, "."); i > 0 && path[:i] == "lan" && inKeys(keySets["lan"], k) {
		return fmt.Sprintf("unknown key here: %s is a key of the zone, one level up (beside address)", pystr(k))
	}
	return "unknown key"
}

// boolKey is _bool: the value (default applied), with an error when it is not a boolean.
func (r *run) boolKey(path string, d dict, key string, def bool) any {
	v := getd(d, key, def)
	if !isBool(v) {
		r.err(path+"."+key, "must be true or false")
	}
	return v
}

// each is iterate(): the entries of an iterated list key (02 section 6.1, R-VAL-16). Absent or null is empty; a list is itself; a string (its
// characters) and a mapping (its keys) keep the documented quirk; anything else (a number, a boolean) records `<path>: must be a list`.
func (r *run) each(path string, v any) []any {
	if v == nil {
		return nil
	}
	items, ok := iterate(v)
	if !ok {
		r.err(path, "must be a list")
		return nil
	}
	return items
}

func sortedStrings(s []string) []string { sort.Strings(s); return s }

func addrSetList(m map[netip.Addr]bool) string {
	s := make([]string, 0, len(m))
	for a := range m {
		s = append(s, a.String())
	}
	return strings.Join(sortedStrings(s), ", ")
}

func inNet(p netip.Prefix, a netip.Addr) bool { return p.Addr().Is4() == a.Is4() && p.Contains(a) }

func (r *run) validate() []string {
	cfg := r.cfg
	cfg = r.section("", cfg)
	r.cfg = cfg

	if h := get(cfg, "hostname"); h == nil || !matchStr(reFullHostname, h) || len(pystr(h)) > 63 { // R-VAL-20: one label or a full name (Q-CFG-16)
		r.err("hostname", "required, lowercase letters/digits/hyphens")
	}
	if has(cfg, "prompt") { // R-CFG-65
		if !r.v2() {
			r.err("prompt", "needs schema_version: 2 (R-CFG-65)")
		} else if p, _ := get(cfg, "prompt").(string); p != "short" && p != "full" {
			r.err("prompt", "must be 'short' or 'full'")
		}
	}
	r.wan = r.section("wan", get(cfg, "wan"))
	r.lan = r.section("lan", get(cfg, "lan"))
	r.ha = r.section("ha", get(cfg, "ha"))
	if !truthy(get(cfg, "wan")) {
		r.err("wan", "required")
	}
	if !truthy(get(cfg, "lan")) {
		r.err("lan", "required")
	}

	r.declared = r.checkLinks(get(cfg, "links"))
	r.checkWAN()
	r.checkLAN()
	r.checkHA()
	r.checkAdvertisePeer()
	r.checkNtp()
	r.checkDHCP()
	r.checkSecondaries()
	r.checkMonitorPerf()
	r.checkVPN(get(cfg, "vpn"))
	r.checkCross()
	r.checkBird()
	r.checkFirewall()
	r.checkLogging()
	return r.errs
}

// ifaceRef is link() (R-VAL-59 to R-VAL-65): how wan, lan and ha.interface name their device.
func (r *run) ifaceRef(path string, d dict, def string) string {
	if has(d, "link") {
		if has(d, "match") {
			r.err(path, "exactly one of 'match' or 'link' is allowed")
		}
		if has(d, "name") && path != "lan" {
			r.err(path+".name", "not allowed with 'link' (the interface is named by the link)")
		}
		ref := get(d, "link")
		if s, ok := ref.(string); ok && r.declared.has(s) {
			r.via = append(r.via, viaRef{path, s})
		} else {
			r.err(path+".link", "'"+pystr(ref)+"' is not a declared link (links:)")
		}
		return pystr(ref)
	}
	m, ok := get(d, "match").(dict)
	if !ok || m.Len() == 0 {
		r.err(path+".match", "required ({mac: ...} or {name: ...})")
	} else {
		for _, k := range m.Keys() {
			if !inKeys(matchKeys, k) {
				r.err(path+".match."+pystr(k), "unknown key")
			}
		}
		if has(m, "mac") {
			chk(r, path+".match.mac", normMAC(get(m, "mac")))
		}
		if nonstr(get(m, "name")) {
			r.err(path+".match.name", mustBeString)
		} else if n := get(m, "name"); truthy(n) && !matchStr(reMatchName, n) { // R-SEC-57
			r.err(path+".match.name", badMatchName)
		}
	}
	n := getd(d, "name", def)
	if !matchStr(reIfname, n) {
		r.err(path+".name", "invalid interface name '"+pystr(n)+"'")
	}
	return pystr(n)
}

func (r *run) addNet(label string, p netip.Prefix) { r.nets = append(r.nets, claim{label, p}) }

func (r *run) checkWAN() {
	cfg, wan := r.cfg, r.wan
	r.wanMode = getd(wan, "mode", "gateway")
	if truthy(get(cfg, "wan")) {
		r.wanName = r.ifaceRef("wan", wan, "wan0")
	}
	if truthy(get(cfg, "wan")) {
		if !isStr(r.wanMode, "gateway", "bird") {
			r.err("wan.mode", "must be 'gateway' or 'bird'")
		}
		a := get(wan, "address")
		bird := isStr(r.wanMode, "bird")
		switch {
		case isStr(a, "dhcp"):
			r.wanDHCP = true
			if bird {
				r.err("wan.address", "'dhcp' cannot be combined with mode 'bird'")
			}
			if truthy(get(wan, "gateway")) {
				r.err("wan.gateway", "not allowed with address 'dhcp'")
			}
		case a == nil:
			r.err("wan.address", "required (CIDR or 'dhcp')")
		default:
			r.wanAddr = chkIface(r, "wan.address", parseIface4(a))
			if r.wanAddr != nil {
				r.addNet("wan", r.wanAddr.net)
				if r.wanAddr.net.Bits() > 30 {
					r.err("wan.address", "prefix must be /30 or larger")
				}
				if r.wanAddr.isNetOrBroadcast() && !splitZoneDict(wan) { // R-SPLIT-12: a split WAN has a network, no node address
					r.err("wan.address", "is the network/broadcast address")
				}
			}
		}
		gw := get(wan, "gateway")
		if isStr(r.wanMode, "gateway") && !r.wanDHCP && !truthy(gw) {
			r.err("wan.gateway", "required when mode is 'gateway' with a static address")
		}
		if bird && truthy(gw) {
			r.err("wan.gateway", "not allowed when mode is 'bird'")
		}
		if truthy(gw) {
			if g, ok := chk(r, "wan.gateway", parseIP4(gw)); ok && r.wanAddr != nil {
				if !inNet(r.wanAddr.net, g) {
					r.err("wan.gateway", g.String()+" is outside "+r.wanAddr.net.String())
				} else if g == r.wanAddr.ip {
					r.err("wan.gateway", "same as the WAN address")
				}
			}
		}
		for i, d := range r.each("wan.dns", get(wan, "dns")) {
			chk(r, fmt.Sprintf("wan.dns[%d]", i), parseIP4(d))
		}
		if servers := get(wan, "dhcp_servers"); servers != nil {
			l, isList := servers.([]any)
			switch {
			case !r.wanDHCP:
				r.err("wan.dhcp_servers", "only with address 'dhcp'")
			case !isList || len(l) == 0:
				r.err("wan.dhcp_servers", "must be a non-empty list of addresses")
			default:
				for i, d := range l {
					chk(r, fmt.Sprintf("wan.dhcp_servers[%d]", i), parseIP4(d))
				}
			}
		}
	}

	wan6 := r.section("wan.ipv6", get(wan, "ipv6"))
	if get(wan, "ipv6") != nil && truthy(get(cfg, "wan")) {
		mode6 := get(wan6, "mode")
		switch {
		case !isStr(mode6, "slaac", "static", "tunnel"):
			r.err("wan.ipv6.mode", "must be one of slaac, static, tunnel (dhcpv6 and dhcpv6-pd are not supported yet)")
		case isStr(mode6, "static"):
			r.wanIPv6Static(wan6)
		case isStr(mode6, "slaac"):
			for _, k := range []string{"address", "gateway", "tunnel"} {
				if has(wan6, k) {
					r.err("wan.ipv6."+k, "not used with mode slaac")
				}
			}
		default:
			for _, k := range []string{"address", "gateway"} {
				if has(wan6, k) {
					r.err("wan.ipv6."+k, "not used with mode tunnel (the tunnel block carries the addresses)")
				}
			}
			r.checkTunnel(get(wan6, "tunnel"))
		}
	}
}

func bothEnds(p netip.Prefix, pred func(netip.Addr) bool) bool {
	return pred(p.Addr()) && pred(lastAddr(p))
}

func v6Special(a netip.Addr) bool { return a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsLoopback() }

func (r *run) wanIPv6Static(wan6 dict) {
	var a6 *iface
	if truthy(get(wan6, "address")) {
		a6 = chkIface(r, "wan.ipv6.address", parseIface6(get(wan6, "address")))
	} else {
		r.err("wan.ipv6.address", "required for mode static")
	}
	if a6 != nil && a6.net.Bits() > 126 {
		r.err("wan.ipv6.address", "prefix must be /126 or larger")
	}
	if a6 != nil && v6Special(a6.ip) {
		r.err("wan.ipv6.address", "must be a global or unique-local address")
	}
	var gw6 netip.Addr
	var gwOK bool
	if truthy(get(wan6, "gateway")) {
		gw6, gwOK = chk(r, "wan.ipv6.gateway", parseIP6(get(wan6, "gateway")))
	} else {
		r.err("wan.ipv6.gateway", "required for mode static")
	}
	if gwOK && a6 != nil && !(gw6.IsLinkLocalUnicast() || inNet(a6.net, gw6)) {
		r.err("wan.ipv6.gateway", gw6.String()+" must be link-local or inside "+a6.net.String())
	}
}

func (r *run) checkTunnel(tv any) {
	t, ok := tv.(dict)
	if !ok {
		r.err("wan.ipv6.tunnel", "required for mode tunnel (type, server_ipv4, client_ipv6, server_ipv6)")
		return
	}
	t = r.section("wan.ipv6.tunnel", t)
	const p = "wan.ipv6.tunnel"
	r.boolKey(p, t, "enabled", true)                // R-HE-7: off keeps the settings, and they are still checked
	if wn := wanIfName(r.cfg); len("he-"+wn) > 15 { // R-VAL-456 (Q-VAL-9): the tunnel interface is he-<wan.name>
		r.err(p, "the tunnel interface he-"+wn+" is longer than 15 characters; shorten wan.name to 12 characters at most")
	}
	if !isStr(get(t, "type"), "he", "6in4") {
		r.err(p+".type", "must be one of he, 6in4")
	}
	var srv netip.Addr
	var srvOK bool
	if truthy(get(t, "server_ipv4")) {
		srv, srvOK = chk(r, p+".server_ipv4", parseIP4(get(t, "server_ipv4")))
	} else {
		r.err(p+".server_ipv4", "required")
	}
	if srvOK && (srv.IsMulticast() || srv.IsLoopback() || srv.IsUnspecified() || srv.IsLinkLocalUnicast()) {
		r.err(p+".server_ipv4", "must be a unicast address")
	}
	var cl *iface
	if truthy(get(t, "client_ipv6")) {
		cl = chkIface(r, p+".client_ipv6", parseIface6(get(t, "client_ipv6")))
	} else {
		r.err(p+".client_ipv6", "required, with prefix (the tunnel /64)")
	}
	var sv6 netip.Addr
	var sv6OK bool
	if truthy(get(t, "server_ipv6")) {
		sv6, sv6OK = chk(r, p+".server_ipv6", parseIP6(get(t, "server_ipv6")))
	} else {
		r.err(p+".server_ipv6", "required (the default next hop)")
	}
	if cl != nil && cl.net.Bits() > 126 {
		r.err(p+".client_ipv6", "prefix must be /126 or larger (the broker gives a /64)")
	}
	if cl != nil && sv6OK && !inNet(cl.net, sv6) {
		r.err(p+".server_ipv6", sv6.String()+" must be inside "+cl.net.String())
	}
	if cl != nil && sv6OK && cl.ip == sv6 {
		r.err(p+".server_ipv6", "must differ from client_ipv6")
	}
	loc := getd(t, "local_ipv4", "auto")
	if !isStr(loc, "auto") {
		if ip, ok := chk(r, p+".local_ipv4", parseIP4(loc)); ok {
			r.checkTunnelLocal(p+".local_ipv4", ip)
		}
	}
	if !intIn(getd(t, "mtu", int64(1480)), 1280, 1480) {
		r.err(p+".mtu", "an integer 1280-1480")
	}
	if !intIn(getd(t, "ttl", int64(255)), 1, 255) {
		r.err(p+".ttl", "an integer 1-255")
	}
	uv := get(t, "update")
	if uv == nil {
		if r.wanDHCP && isStr(loc, "auto") {
			r.err(p+".update", "required when the WAN address is dhcp and local_ipv4 is auto (the broker has to learn the new address)")
		}
		return
	}
	u := r.section(p+".update", uv)
	tid := get(u, "tunnel_id")
	tidOK := false
	if n, isInt := asBig(tid); isInt {
		tidOK = n.Sign() > 0
	} else if s, isS := tid.(string); isS {
		tidOK = allDigits(s)
	}
	if !tidOK {
		r.err(p+".update.tunnel_id", "required, numeric")
	}
	if un, isS := get(u, "username").(string); !isS || un == "" {
		r.err(p+".update.username", "required")
	}
	if pf := get(u, "password_file"); !truthy(pf) || !isAbs(pf) {
		r.err(p+".update.password_file", "required, an absolute path (mode 0600; the password never goes in gateway.yml)")
	} else if why := secretfiles.Confine(secretfiles.KeyHE, pf.(string)); why != "" { // R-SEC-41
		r.err(p+".update.password_file", why)
	}
	if has(u, "url") && !hasPrefixStr(get(u, "url"), "https://") {
		r.err(p+".update.url", "an https:// URL (the update key is sent with it, so plain http is refused; default https://ipv4.tunnelbroker.net/nic/update)")
	}
}

var lanServices = []string{"ssh", "dhcp", "dns", "icmp", "api"}

// R-CFG-12: lan is one mapping (v1) or a non-empty list of them, one per zone
func (r *run) checkLAN() {
	cfg, lan := r.cfg, r.lan
	if truthy(get(cfg, "lan")) {
		r.lanName = r.ifaceRef("lan", lan, "lan0")
	}
	r.dhcp = r.section("lan.dhcp", get(lan, "dhcp"))
	r.lanDNS = r.section("lan.dns", get(lan, "dns"))
	r.lanDHCPOn = getd(r.dhcp, "enabled", true)
	if !truthy(get(cfg, "lan")) {
		return
	}
	if !isStr(getd(lan, "mode", "flat"), "flat", "bird") {
		r.err("lan.mode", "must be 'flat' or 'bird'")
	}
	if truthy(get(lan, "address")) {
		r.lanAddr = chkIface(r, "lan.address", parseIface4(get(lan, "address")))
	} else {
		r.err("lan.address", "required")
	}
	if r.lanAddr != nil {
		r.addNet("lan", r.lanAddr.net)
		if r.lanAddr.net.Bits() > 29 {
			r.err("lan.address", "prefix must be /29 or larger")
		}
		if r.lanAddr.isNetOrBroadcast() && !splitZoneDict(lan) { // R-SPLIT-12: a split zone has a network, no node address
			r.err("lan.address", "is the network/broadcast address")
		}
	}
	r.lanDomain = get(lan, "domain")
	if r.lanDomain != nil && !matchStr(reDomain, r.lanDomain) {
		r.err("lan.domain", "invalid domain '"+pystr(r.lanDomain)+"'")
	}
	if !isBool(r.lanDHCPOn) {
		r.err("lan.dhcp.enabled", "must be true or false")
	}
	if !isBool(getd(r.lanDNS, "enabled", true)) {
		r.err("lan.dns.enabled", "must be true or false")
	}
	for i, f := range r.each("lan.dns.forwarders", get(r.lanDNS, "forwarders")) {
		chk(r, fmt.Sprintf("lan.dns.forwarders[%d]", i), parseIP4(f))
	}
	if get(lan, "ipv6") != nil {
		r.checkLANIPv6()
	}
	if has(lan, "to_wan") && !isStr(get(lan, "to_wan"), "allow", "deny") {
		r.err("lan.to_wan", "must be 'allow' or 'deny'")
	}
	if has(lan, "to_local") {
		if l, ok := get(lan, "to_local").([]any); !ok {
			r.err("lan.to_local", "must be a list")
		} else {
			for _, sv := range l {
				if !isStr(sv, lanServices...) {
					r.err("lan.to_local", "unknown service '"+pystr(sv)+"' (allowed: api, dhcp, dns, icmp, ssh)")
				}
			}
			r.noTwice("lan.to_local", l, lanServices)
		}
	}
	if b, _ := r.lanDHCPOn.(bool); b {
		if e, ok := getd(r.lanDNS, "enabled", true).(bool); ok && !e && !truthy(get(r.wan, "dns")) {
			r.raw("lan.dns.enabled is false and wan.dns is empty: DHCP would hand clients no DNS server")
		}
	}
}

func (r *run) checkLANIPv6() {
	lan6 := r.section("lan.ipv6", get(r.lan, "ipv6"))
	var pre *netip.Prefix
	if truthy(get(lan6, "prefix")) {
		if p, ok := chk(r, "lan.ipv6.prefix", parseNet6(get(lan6, "prefix"))); ok {
			pre = &p
		}
	} else {
		r.err("lan.ipv6.prefix", "required (an explicit /64, e.g. 2001:db8:1::/64 or fd00:20::/64)")
	}
	if pre != nil && pre.Bits() != 64 {
		r.err("lan.ipv6.prefix", pre.String()+" must be a /64 (router advertisements and SLAAC need it)")
	}
	if pre != nil && (bothEnds(*pre, netip.Addr.IsLinkLocalUnicast) || bothEnds(*pre, netip.Addr.IsMulticast) || bothEnds(*pre, netip.Addr.IsLoopback)) {
		r.err("lan.ipv6.prefix", "must be a global or unique-local prefix")
	}
	if get(lan6, "address") != nil {
		la6 := chkIface(r, "lan.ipv6.address", parseIface6(get(lan6, "address")))
		if la6 != nil && pre != nil && (la6.net != *pre || la6.ip == pre.Addr()) {
			r.err("lan.ipv6.address", pystr(get(lan6, "address"))+" must be a host address inside "+pre.String())
		}
	}
	if !isBool(getd(lan6, "ra", true)) {
		r.err("lan.ipv6.ra", "must be true or false")
	}
	d6 := getd(lan6, "dns", "auto")
	if b, isB := d6.(bool); !isStr(d6, "auto") && !(isB && !b) {
		l, ok := d6.([]any)
		if !ok || len(l) == 0 {
			r.err("lan.ipv6.dns", "'auto', false, or a list of IPv6 addresses")
		} else {
			for i, a := range l {
				chk(r, fmt.Sprintf("lan.ipv6.dns[%d]", i), parseIP6(a))
			}
		}
	}
}

func (r *run) checkDHCP() {
	if !truthy(get(r.cfg, "lan")) {
		return
	}
	if b, _ := r.lanDHCPOn.(bool); !b || r.lanAddr == nil {
		return
	}
	dhcp, lanAddr := r.dhcp, r.lanAddr
	if o, given := dhcp.Get("options"); given { // R-DHCP-16: the zone's overrides
		checkDhcpOptions(r.err, "lan.dhcp.options", o, zoneDhcpOptionKeys)
	}
	if !truthy(get(dhcp, "range")) {
		r.err("lan.dhcp.range", "required when DHCP is enabled")
	} else if rg, ok := chk(r, "lan.dhcp.range", parseRange(get(dhcp, "range"))); ok {
		net := lanAddr.net
		lo, hi := rg.lo, rg.hi
		if !inNet(net, lo) || !inNet(net, hi) {
			r.err("lan.dhcp.range", fmt.Sprintf("%s - %s is outside %s", lo, hi, net))
		} else if lo == net.Addr() || hi == lastAddr(net) {
			r.err("lan.dhcp.range", "includes the network/broadcast address")
		}
		type res struct {
			what string
			ip   netip.Addr
		}
		reserved := []res{{"lan.address", lanAddr.ip}}
		if r.vipLan != nil {
			reserved = append(reserved, res{"ha.vip.lan", r.vipLan.ip})
		}
		for _, x := range reserved {
			if lo.Compare(x.ip) <= 0 && x.ip.Compare(hi) <= 0 {
				r.err("lan.dhcp.range", fmt.Sprintf("contains %s (%s)", x.what, x.ip))
			}
		}
	}
	if !intAtLeast(getd(dhcp, "lease_time", int64(3600)), 60) {
		r.err("lan.dhcp.lease_time", "integer seconds, at least 60")
	}
	rels := relayReservationNets(dhcp)
	seenIP := map[netip.Addr]int{}
	seenMAC := map[string]int{}
	seenHost := map[string]int{}
	for i, rv := range r.each("lan.dhcp.reservations", get(dhcp, "reservations")) {
		p := fmt.Sprintf("lan.dhcp.reservations[%d]", i)
		rd, ok := rv.(dict)
		if !ok {
			r.err(p, "must be a mapping")
			continue
		}
		r.unknown(p, rd, []string{"hostname", "mac", "ip", "options"})
		if o, given := rd.Get("options"); given { // R-DHCP-16: this host's own overrides
			checkDhcpOptions(r.err, p+".options", o, reservationDhcpOptionKeys)
		}
		mac, macOK := chk(r, p+".mac", normMAC(getd(rd, "mac", "")))
		ip, ipOK := chk(r, p+".ip", parseIP4(getd(rd, "ip", "")))
		hn := get(rd, "hostname")
		if hn != nil && !matchStr(reHostname, hn) {
			r.err(p+".hostname", "invalid hostname '"+pystr(hn)+"'")
		}
		if ipOK && !inNet(lanAddr.net, ip) {
			if rs, inRelay := relayFor(rels, ip); inRelay { // R-VAL-453: a reservation in one of the zone's relay subnets
				switch {
				case ip == rs.net.Addr() || ip == lastAddr(rs.net):
					r.err(p+".ip", ip.String()+" is the network/broadcast address of relay subnet "+rs.net.String())
				case ip == rs.gw:
					r.err(p+".ip", ip.String()+" collides with the gateway of relay subnet "+rs.net.String())
				}
			} else {
				r.err(p+".ip", ip.String()+" is outside "+lanAddr.net.String())
			}
		}
		if ipOK {
			if ip == lanAddr.net.Addr() || ip == lastAddr(lanAddr.net) {
				r.err(p+".ip", ip.String()+" is the network/broadcast address")
			}
			if ip == lanAddr.ip || (r.vipLan != nil && ip == r.vipLan.ip) {
				r.err(p+".ip", ip.String()+" collides with the gateway address")
			}
			if j, dup := seenIP[ip]; dup {
				r.err(p+".ip", fmt.Sprintf("%s already used by reservation %d", ip, j))
			}
			seenIP[ip] = i
		}
		if macOK {
			if j, dup := seenMAC[mac]; dup {
				r.err(p+".mac", fmt.Sprintf("%s already used by reservation %d", mac, j))
			}
			seenMAC[mac] = i
		}
		if truthy(hn) {
			k := pyrepr(hn)
			if j, dup := seenHost[k]; dup {
				r.err(p+".hostname", fmt.Sprintf("'%s' already used by reservation %d", pystr(hn), j))
			}
			seenHost[k] = i
		}
		// Q-DHCP-6: a reservation inside the dynamic range is accepted (R-VAL-220 removed); Kea skips reserved addresses when it allocates (R-DHCP-14)
	}
}

func (r *run) checkMonitorPerf() {
	cfg := r.cfg
	mon := r.section("monitor", get(cfg, "monitor"))
	if !intIn(getd(mon, "nflog_group", int64(1)), 0, 65535) {
		r.err("monitor.nflog_group", "must be an integer 0-65535")
	}
	if !isBool(getd(mon, "detail", false)) {
		r.err("monitor.detail", "must be true or false")
	}
	if nr := get(mon, "nflog_rate"); nr != nil && !intAtLeast(nr, 0) {
		r.err("monitor.nflog_rate", "must be a whole number of packets per second (default 100, 0 = unlimited)")
	}
	perf := r.section("performance", get(cfg, "performance"))
	for _, k := range []string{"flowtable", "rule_counters", "tunnel_counters"} {
		if !isBool(getd(perf, k, false)) {
			r.err("performance."+k, "must be true or false")
		}
	}
	if cm := get(perf, "conntrack_max"); cm != nil && !intIn(cm, 1024, 16777216) {
		r.err("performance.conntrack_max", "must be an integer 1024-16777216")
	}
	if q := get(perf, "queues"); q != nil && !intIn(q, 1, 64) {
		r.err("performance.queues", "must be an integer 1-64 (NIC queue pairs)")
	}
	if has(perf, "nic") {
		r.checkNIC("performance.nic", get(perf, "nic"))
	}
	if b, ok := get(perf, "flowtable").(bool); ok && b && r.haOn {
		r.err("performance.flowtable", "cannot be combined with ha (offloaded flows are not kept in sync by conntrackd)")
	}
	if truthy(get(cfg, "lan")) {
		dns := r.lanDNS
		if !isBool(getd(dns, "query_log", false)) {
			r.err("lan.dns.query_log", "must be true or false")
		}
		if !isStr(getd(dns, "policy", "full"), "full", "local") {
			r.err("lan.dns.policy", "must be 'full' or 'local'")
		}
		if !isBool(getd(dns, "register_leases", false)) {
			r.err("lan.dns.register_leases", "must be true or false")
		}
		if truthy(get(dns, "register_leases")) && !truthy(r.lanDomain) {
			r.err("lan.dns.register_leases", "needs lan.domain (the zone the names are registered in)")
		}
		if !matchStr(reRetain, getd(dns, "query_log_retain", "14d")) {
			r.err("lan.dns.query_log_retain", "use a number of days or hours, e.g. 14d or 48h")
		}
	}
}

// zoneNames is zone_names(): the LAN zone names of a config.
func zoneNames(cfg dict) []string {
	lan := get(cfg, "lan")
	var entries []any
	if l, ok := lan.([]any); ok {
		entries = l
	} else {
		entries = []any{lan}
	}
	var out []string
	for _, e := range entries {
		if d, ok := e.(dict); ok {
			if has(d, "link") {
				out = append(out, pystr(getd(d, "name", get(d, "link"))))
			} else {
				out = append(out, pystr(getd(d, "name", "lan0")))
			}
		}
	}
	return out
}

var _ = config.Timestamp("")

// checkTunnelLocal is R-VAL-457 (Q-VAL-6): an explicit local_ipv4 is a unicast address and, on a static WAN without HA, one of the WAN's own addresses
// (wan.address or a wan.secondary). With HA the cross check (R-VAL-104's neighbour in cross.go) asks for the WAN VIP; on a DHCP WAN the address is not known.
func (r *run) checkTunnelLocal(path string, ip netip.Addr) {
	if !ip.IsGlobalUnicast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		r.err(path, ip.String()+" must be a unicast address")
		return
	}
	if haD, _ := get(r.cfg, "ha").(dict); (haD != nil && truthy(get(haD, "enabled"))) || r.wanAddr == nil { // checkHA has not run yet
		return
	}
	if ip == r.wanAddr.ip {
		return
	}
	if l, ok := get(r.wan, "secondary").([]any); ok {
		for _, s := range l {
			if a, err := netip.ParseAddr(strings.SplitN(pystr(s), "/", 2)[0]); err == nil && a == ip {
				return
			}
		}
	}
	r.err(path, ip.String()+" is not an address of the WAN (wan.address "+r.wanAddr.ip.String()+" or a wan.secondary)")
}
