// SPDX-License-Identifier: GPL-2.0-only

// Package model is the typed, resolved view of a validated gateway.yml (spec file 01, section 4: R-CFG-29 to R-CFG-45).
// Renderers and the CLI work from it, never from the raw document, so that defaults and derived values live in one place.
// The json tags are the field names of the formula's model (dmz/model.py); they are what the differential test compares.
package model

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/shaping"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

// Iface is an address with its prefix, host bits kept (the formula's IPv4Interface / IPv6Interface).
type Iface struct {
	Addr netip.Addr
	Net  netip.Prefix // masked
}

func (i Iface) String() string { return i.Addr.String() + "/" + strconv.Itoa(i.Net.Bits()) }

// MarshalText makes an Iface print as `addr/len`.
func (i Iface) MarshalText() ([]byte, error) { return []byte(i.String()), nil }

// Link is a physical interface: wan, lan, ha.
type Link struct {
	Name      string  `json:"name"`
	Mac       string  `json:"mac"`
	Addr      *Iface  `json:"addr"` // nil only for a DHCP WAN
	Secondary []Iface `json:"secondary"`
	MatchName *string `json:"match_name"`     // kernel name, when matched by name instead of MAC
	Via       *string `json:"via"`            // the declared `links:` entry this interface sits on (then Mac and MatchName are empty)
	LLDP      *LLDP   `json:"lldp,omitempty"` // R-LINK-14: this link's own `lldp:` (overrides the top-level default); nil when absent
}

// LLDP is an `lldp: {enabled, advertise}` mapping (R-LINK-14, Q-LINK-2); a nil field is "not set here".
type LLDP struct {
	Enabled   *bool `json:"enabled,omitempty"`
	Advertise *bool `json:"advertise,omitempty"`
}

// LLDPFor says whether networkd receives (LLDP=yes) and sends (EmitLLDP) LLDP on a link (R-LINK-14): the link's own setting, else the top-level
// one, else off. The WAN sends only on its own `advertise: true`.
func (m *Model) LLDPFor(l Link, wan bool) (receive, send bool) {
	pick := func(f func(*LLDP) *bool) bool {
		if l.LLDP != nil {
			if v := f(l.LLDP); v != nil {
				return *v
			}
		}
		if m.LLDP != nil {
			if v := f(m.LLDP); v != nil {
				return *v
			}
		}
		return false
	}
	receive = pick(func(x *LLDP) *bool { return x.Enabled })
	send = pick(func(x *LLDP) *bool { return x.Advertise })
	if wan { // the top-level default never reaches the WAN: it sends only when the WAN's own `lldp.advertise` is true (Q-LINK-2 amendment)
		send = l.LLDP != nil && l.LLDP.Advertise != nil && *l.LLDP.Advertise
	}
	return receive, send
}

// WanLLDPAdvertise is true while the WAN link sends LLDP (`wan.lldp.advertise: true`, R-LINK-14): the box then names itself to the upstream device, which
// is a persistent warning (AL-LINK-1; plan, validate and doctor lines). A shared-WAN underlay never sends.
func (m *Model) WanLLDPAdvertise() bool {
	_, send := m.LLDPFor(m.Wan.Link, true)
	return send
}

// Member is one member of a bond or bridge.
type Member struct {
	Link      *string `json:"link"`
	Mac       string  `json:"mac"`
	MatchName *string `json:"match_name"`
	Vlans     []int64 `json:"vlans"`
	Pvid      *int64  `json:"pvid"`
	Untagged  []int64 `json:"untagged"`
}

// NetLink is a declared layer-2 device: ethernet, bond, bridge or vlan (R-CFG-42).
type NetLink struct {
	Name          string   `json:"name"`
	Kind          string   `json:"kind"`
	MTU           *int64   `json:"mtu"`
	Mac           string   `json:"mac"`
	MatchName     *string  `json:"match_name"`
	Mode          *string  `json:"mode"`
	LacpRate      *string  `json:"lacp_rate"`
	Hash          *string  `json:"hash"`
	Miimon        *int64   `json:"miimon"`
	Primary       *string  `json:"primary"`
	Members       []Member `json:"members"`
	Stp           bool     `json:"stp"`
	VlanFiltering bool     `json:"vlan_filtering"`
	Parent        *string  `json:"parent"`
	Vid           *int64   `json:"vid"`
	NIC           *NIC     `json:"nic,omitempty"` // Q-LINK-5: ethernet only
}

type Reservation struct {
	Hostname *string    `json:"hostname"`
	Mac      string     `json:"mac"`
	IP       netip.Addr `json:"ip"`
	// Options is reservations[].options (R-DHCP-16): this host's own option 6, 42, 15, 66 and 67, over its subnet's; nil when none is given.
	Options *DhcpOptions `json:"options,omitempty"`
}

// DhcpOptions are the DHCP options an `options` mapping overrides (R-DHCP-12, R-DHCP-16): the zone's (dns_servers, tftp_server, boot_file), a
// relay subnet's and a reservation's (all five). An empty field keeps what the level above hands out.
type DhcpOptions struct {
	DnsServers []netip.Addr `json:"dns_servers,omitempty"` // option 6
	NtpServers []netip.Addr `json:"ntp_servers,omitempty"` // option 42
	Domain     *string      `json:"domain,omitempty"`      // option 15
	TftpServer string       `json:"tftp_server,omitempty"` // option 66; also next-server (siaddr) when it is an IPv4 address
	BootFile   string       `json:"boot_file,omitempty"`   // option 67 and the BOOTP file field
}

// IPRange is the DHCP range, first and last address; it prints as a two-element list.
type IPRange struct{ Lo, Hi netip.Addr }

func (r IPRange) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf(`["%s","%s"]`, r.Lo, r.Hi)), nil
}

type Dhcp struct {
	Enabled      bool          `json:"enabled"`
	Range        *IPRange      `json:"range"`
	LeaseTime    int64         `json:"lease_time"`
	Reservations []Reservation `json:"reservations"`
	// NtpServers is lan.dhcp.ntp_servers (schema v2, R-TIME-8): DHCP option 42 written by hand. Empty: the generated value, if any.
	NtpServers []netip.Addr `json:"ntp_servers,omitempty"`
	// Options is lan.dhcp.options (R-DHCP-16): the zone's own option 6, 66 and 67 instead of the generated ones; nil when none is given.
	Options *DhcpOptions `json:"options,omitempty"`
	// RelaySubnets is lan.dhcp.relay_subnets (schema v2, R-DHCP-10): remote subnets served through a DHCP relay on this zone's network.
	RelaySubnets []RelaySubnet `json:"relay_subnets,omitempty"`
}

// RelaySubnet is one entry of lan.dhcp.relay_subnets (R-DHCP-10 to R-DHCP-12): a subnet the box has no interface on, whose clients reach Kea through a
// relay (giaddr inside Net). Via is the relay's address on the zone's network, the next hop of the route back to Net (R-DHCP-11).
type RelaySubnet struct {
	Net         netip.Prefix `json:"subnet"`
	Range       IPRange      `json:"range"`
	Via         netip.Addr   `json:"via"`
	Gateway     netip.Addr   `json:"gateway"` // the router handed to the clients (option 3); the subnet's first address when the document names none
	DhcpOptions              // options: replace the zone's options 6, 42, 15, 66 and 67 (R-DHCP-12, R-DHCP-16)
}

// KeaID is the Kea subnet id of a relay subnet (R-DHCP-10, Q-DHCP-1): the network address as a number. Distinct subnets that do not overlap have distinct
// network addresses, validation keeps the subnet out of 0.0.0.0/8 so the id never meets a zone's small position id, and the id does not move when another
// subnet is added or removed.
func (r RelaySubnet) KeaID() uint32 {
	b := r.Net.Addr().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// RelayNets are the zone's relay subnets as prefixes (R-DHCP-12).
func (l *Lan) RelayNets() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range l.Dhcp.RelaySubnets {
		out = append(out, r.Net)
	}
	return out
}

type Dns struct {
	Enabled        bool         `json:"enabled"`
	Forwarders     []netip.Addr `json:"forwarders"`
	QueryLog       bool         `json:"query_log"`
	QueryLogRetain string       `json:"query_log_retain"` // "14d" / "48h"
	Policy         string       `json:"policy"`           // full | local
	RegisterLeases bool         `json:"register_leases"`
	AdvertisePeer  bool         `json:"advertise_peer,omitempty"` // R-DNSN-6 (schema v2): DHCP option 6 also lists the real LAN addresses of both nodes
}

// RetainHours is the query log retention in hours (R-CFG-34).
func (d Dns) RetainHours() int {
	n, _ := strconv.Atoi(d.QueryLogRetain[:len(d.QueryLogRetain)-1])
	if d.QueryLogRetain[len(d.QueryLogRetain)-1] == 'd' {
		return n * 24
	}
	return n
}

// HostOverride is a dns.overrides.hosts entry: a name answered by the box itself.
type HostOverride struct {
	Name  string       `json:"name"` // lower case, trailing dot
	Addrs []netip.Addr `json:"addrs"`
	Only  []string     `json:"only"`
}

// ZoneOverride is a dns.overrides.zones entry: a zone forwarded elsewhere or blocked.
type ZoneOverride struct {
	Zone      string       `json:"zone"` // lower case, trailing dot
	Forward   []netip.Addr `json:"forward"`
	Via       *string      `json:"via"`
	Action    *string      `json:"action"`
	Address   *netip.Addr  `json:"address"`
	Only      []string     `json:"only"`
	OnFailure string       `json:"on_failure"`
	Source    *netip.Addr  `json:"source"`
}

// DnsConf is the box-wide `dns:` section.
type DnsConf struct {
	Mode    string         `json:"mode"`
	Servers []netip.Addr   `json:"servers"`
	Dnssec  bool           `json:"dnssec"`
	Retain  *string        `json:"retain"` // dns.log.retain; nil = the longest lan.dns.query_log_retain
	Hosts   []HostOverride `json:"hosts"`
	Zones   []ZoneOverride `json:"zones"`
	// DenyNames is dns.deny_names (R-DNSN-12 (3)): labels a LAN client may not claim through DHCP, besides leasezones.Denied.
	DenyNames []string `json:"deny_names,omitempty"`
}

type BrokerUpdate struct {
	TunnelID     string `json:"tunnel_id"`
	Username     string `json:"username"`
	PasswordFile string `json:"password_file"`
	URL          string `json:"url"`
}

// Tunnel6 is a 6in4 tunnel (type he or 6in4).
type Tunnel6 struct {
	Type    string        `json:"type"`
	Server  netip.Addr    `json:"server"`
	Client  Iface         `json:"client"`
	Server6 netip.Addr    `json:"server6"`
	Local   *netip.Addr   `json:"local"` // nil = follow the WAN address ("auto")
	MTU     int64         `json:"mtu"`
	TTL     int64         `json:"ttl"`
	Update  *BrokerUpdate `json:"update"`
}

type WanV6 struct {
	Mode    string      `json:"mode"` // slaac | static | tunnel
	Addr    *Iface      `json:"addr"`
	Gateway *netip.Addr `json:"gateway"`
	Tunnel  *Tunnel6    `json:"tunnel"`
}

type LanV6 struct {
	Prefix netip.Prefix `json:"prefix"`
	Addr   Iface        `json:"addr"` // this node's own address in the prefix
	Vip    *Iface       `json:"vip"`  // HA: the shared gateway address (ha.vip.lan6)
	Ra     bool         `json:"ra"`
	Dns    []netip.Addr `json:"dns"` // advertised as RDNSS
}

// Pinhole is a firewall.inbound entry.
type Pinhole struct {
	To    netip.Addr `json:"to"`
	Proto string     `json:"proto"`
	Ports [][2]int64 `json:"ports"`
	Src   string     `json:"src"` // wan | any
}

type Wan struct {
	Link
	IPv6        *WanV6       `json:"ipv6"`
	Mode        string       `json:"mode"` // gateway | bird
	DHCP        bool         `json:"dhcp"`
	Gateway     *netip.Addr  `json:"gateway"`
	Dns         []netip.Addr `json:"dns"`
	DHCPServers []netip.Addr `json:"dhcp_servers"`
	// Shaping is the v2 `wan.shaping` section (F-1, Q-NET-5); nil when absent.
	Shaping *shaping.Config `json:"shaping,omitempty"`
	// Monitor is the v2 `wan.monitor` pinger (R-ALERT-14, Q-NET-8); nil when absent or off.
	Monitor *wanmon.Config `json:"monitor,omitempty"`
	// TunnelOff is a 6in4 tunnel switched off (`wan.ipv6.tunnel.enabled: false`, R-HE-7): IPv6 is then nil, its settings stay in the file.
	TunnelOff bool `json:"tunnel_off,omitempty"`
	// SuppressGarp is `wan.suppress_garp` (R-NET-15, Q-NET-10): dmzd does not announce the static WAN addresses.
	SuppressGarp bool `json:"suppress_garp,omitempty"`
	// Tier and Check are the WAN's as a multi-WAN member (R-MWAN-1, R-MWAN-2); meaningful only with uplinks.
	Tier  int        `json:"tier,omitempty"`
	Check mwan.Check `json:"check"`
}

// Uplink is one `uplinks` entry (R-MWAN-1, Q-RT-3): a further WAN beside the WAN. Its member index is its position plus one (mwan.Table, mwan.Mark).
type Uplink struct {
	Link
	DHCP        bool         `json:"dhcp"`
	Gateway     *netip.Addr  `json:"gateway"` // nil with DHCP
	DHCPServers []netip.Addr `json:"dhcp_servers"`
	Tier        int          `json:"tier"`
	Check       mwan.Check   `json:"check"`
}

// UplinkMember is one member of a multi-WAN box (multiwan.md section 2): the WAN (index 0) or an uplink.
type UplinkMember struct {
	Index int
	Name  string // the interface
	Tier  int
	Check mwan.Check
	DHCP  bool
	Addr  *Iface      // the static address; nil with DHCP
	Gw    *netip.Addr // the static gateway; nil with DHCP
}

// Table is the member's routing table; Mark its packet and conntrack mark (multiwan.md section 2).
func (x UplinkMember) Table() int   { return mwan.Table(x.Index) }
func (x UplinkMember) Mark() uint32 { return mwan.Mark(x.Index) }

// Members are the WAN and the uplinks in member order; nil without `uplinks` (one WAN: nothing of multi-WAN is rendered).
func (m *Model) Members() []UplinkMember {
	if len(m.Uplinks) == 0 || m.Wan == nil {
		return nil
	}
	out := []UplinkMember{{Index: 0, Name: m.Wan.Name, Tier: m.Wan.Tier, Check: m.Wan.Check, DHCP: m.Wan.DHCP, Addr: m.Wan.Addr, Gw: m.Wan.Gateway}}
	for i, u := range m.Uplinks {
		out = append(out, UplinkMember{Index: i + 1, Name: u.Name, Tier: u.Tier, Check: u.Check, DHCP: u.DHCP, Addr: u.Addr, Gw: u.Gateway})
	}
	return out
}

// PickMembers are the members as the choice sees them (multiwan.md section 3); nil without uplinks.
func (m *Model) PickMembers() []mwan.Member {
	var out []mwan.Member
	for _, x := range m.Members() {
		out = append(out, mwan.Member{Name: x.Name, Tier: x.Tier, Mark: x.Mark()})
	}
	return out
}

// AnnounceAddrs are the WAN addresses dmzd announces with gratuitous ARP (R-NET-15, Q-NET-10): the static IPv4 address and every secondary. None for a DHCP WAN
// (dhcpcd announces its lease), a shared WAN (the pivot announces, R-SW-11), a split pair (the slices' VIPs are the elector's) or `suppress_garp`.
func (m *Model) AnnounceAddrs() []netip.Addr {
	w := m.Wan
	if w == nil || w.SuppressGarp || w.DHCP || w.Addr == nil || (m.Ha != nil && (m.Ha.Shared != nil || m.Ha.IsSplit())) {
		return nil
	}
	out := []netip.Addr{}
	for _, i := range append([]Iface{*w.Addr}, w.Secondary...) {
		if i.Addr.Is4() {
			out = append(out, i.Addr)
		}
	}
	return out
}

// TunnelName is the 6in4 device of a WAN: he-<wan> (R-CFG-29).
func (w *Wan) TunnelName() string { return "he-" + w.Name }

type Lan struct {
	Link
	Mode    string   `json:"mode"` // flat | bird
	Domain  *string  `json:"domain"`
	Dhcp    Dhcp     `json:"dhcp"`
	Dns     Dns      `json:"dns"`
	Vip     *Iface   `json:"vip"`  // shared LAN address when HA is on (first zone only)
	Zone    string   `json:"zone"` // the zone name
	IPv6    *LanV6   `json:"ipv6"`
	ToWan   *bool    `json:"to_wan"`   // per-zone override of firewall.lan_to_wan
	ToLocal []string `json:"to_local"` // per-zone override of firewall.lan_to_local; nil = the global value
	// NtpOff is lan.ntp.enabled: false (schema v2, R-TIME-5): chrony does not serve this zone's clients. The default is serving.
	NtpOff bool `json:"ntp_off,omitempty"`
	// Remote is lan.remote_networks (schema v2, R-NAT-7, Q-FW-13): networks behind a router on this zone. Declared, never learned.
	// For the list form this is the whole value; for the mapping form (R-RTG-15) it is `allow`.
	Remote []netip.Prefix `json:"remote_networks,omitempty"`
	// RemoteDeny is remote_networks.deny (R-RTG-15): never believed from BGP; deny beats allow at any prefix length.
	RemoteDeny []netip.Prefix `json:"remote_deny,omitempty"`
	// RemoteLearn is remote_networks.learn: "bgp" or "" (the list form never learns).
	RemoteLearn string `json:"remote_learn,omitempty"`
}

// ClientNets are the networks whose clients this zone serves (R-NAT-7, R-DHCP-12): its own, the static routes and relay subnets of the zone (m.Routes holds both) and its remote networks.
// They are the masquerade source set, the resolver's and the time service's clients, and the legal sources on the zone. A remote network is an
// envelope (Q-RTG-9): the networks the box has elsewhere are carved out of it, so the list holds disjoint prefixes.
func (m *Model) ClientNets(l *Lan) []netip.Prefix {
	out := append([]netip.Prefix{}, l.Networks()...)
	add := func(p netip.Prefix) {
		if p.Addr().Is4() && !containsPrefix(out, p) {
			out = append(out, p)
		}
	}
	for _, r := range m.Routes {
		if r.Zone == l.Zone {
			add(r.To)
		}
	}
	holes := append(append([]netip.Prefix{}, out...), m.envelopeHoles(l)...) // Q-RTG-9: what the zone already lists and what the box has elsewhere
	for _, p := range l.Remote {
		for _, q := range subtractPrefixes(p, holes) {
			add(q)
		}
	}
	return out
}

// AllClientNets are the ClientNets of every zone (the `lan_nets` set).
func (m *Model) AllClientNets() []netip.Prefix {
	var out []netip.Prefix
	for _, l := range m.Lans {
		for _, n := range m.ClientNets(l) {
			if !containsPrefix(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// ServesTime reports whether the host serves NTP to this zone's clients (R-TIME-5): a schema 2 document (m.Time set) and not switched off for the zone.
func (m *Model) ServesTime(l *Lan) bool { return m.Time != nil && !l.NtpOff }

// TimeSource is one entry of time.servers (R-TIME-2): a plain string is a server, a mapping may say pool and nts.
type TimeSource struct {
	Host string `json:"host"`
	Pool bool   `json:"pool,omitempty"`
	NTS  bool   `json:"nts,omitempty"`
}

// TimeConf is the host's time service (Q-TIME-1, R-TIME-1): chrony always runs; only the upstream list is the admin's. Nil in a schema 1 document.
type TimeConf struct {
	Servers []TimeSource `json:"servers"`
	Custom  bool         `json:"custom,omitempty"` // time.servers was given (the defaults are not used)
	TZ      string       `json:"tz,omitempty"`     // time.tz (R-TIME-17); empty: DefaultTZ
}

// DefaultTZ is the TZ of every service and login when time.tz is not set (R-TIME-17, R-HA-58; owner, 2026-12-11: "we should default to UTC0
// but allow it to be overrideen in dmzd.yml", "set TZ in a fashion that causes all services and logins to get the variable, and we'll leave
// /etc/localtime alone"): a POSIX rule, so no program reads a zone file, a failover on a hung disk included.
const DefaultTZ = "UTC0"

// TZ is the system's TZ (R-TIME-17): time.tz, or DefaultTZ (schema 1 too, where there is no time section).
// ShortHostname is the hostname's first label: the name where one label is needed, the box's name on each LAN (R-VAL-20, Q-CFG-16).
func (m *Model) ShortHostname() string { s, _, _ := strings.Cut(m.Hostname, "."); return s }

func (m *Model) TZ() string {
	if m.Time != nil && m.Time.TZ != "" {
		return m.Time.TZ
	}
	if m.LocalZone != "" { // Q-TIME-2: the box's own zone
		return m.LocalZone
	}
	return DefaultTZ
}

// DefaultTimeServers is the list used when time.servers is absent or empty (R-TIME-2): a pool and time.cloudflare.com with NTS.
func DefaultTimeServers() []TimeSource {
	return []TimeSource{{Host: "2.pool.ntp.org", Pool: true}, {Host: "time.cloudflare.com", NTS: true}}
}

// ServiceIP is the address clients use as router and DNS server (the VIP under HA).
func (l *Lan) ServiceIP() netip.Addr {
	if l.Vip != nil {
		return l.Vip.Addr
	}
	return l.Addr.Addr
}

// Networks is the network of the address, then those of the secondaries, without duplicates.
func (l *Lan) Networks() []netip.Prefix {
	nets := []netip.Prefix{l.Addr.Net}
	for _, s := range l.Secondary {
		if !containsPrefix(nets, s.Net) {
			nets = append(nets, s.Net)
		}
	}
	return nets
}

func containsPrefix(l []netip.Prefix, p netip.Prefix) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

// SharedWan is ha.wan.shared (R-CFG-38): one MAC and one DHCP address for the pair.
type SharedWan struct {
	Mac             string         `json:"mac"`
	Underlay        string         `json:"underlay"`
	PeerLan         netip.Addr     `json:"peer_lan"`
	Witness         *netip.Addr    `json:"witness"`
	UnderlayAddr    *Iface         `json:"underlay_addr"`
	UnderlayGateway *netip.Addr    `json:"underlay_gateway"`
	UnderlayRoutes  []netip.Prefix `json:"underlay_routes"`
	TakebackMode    string         `json:"takeback_mode"`
	TakebackDelay   int64          `json:"takeback_delay"`
	TakebackWindow  *string        `json:"takeback_window"` // "HH:MM-HH:MM"
	TakebackMax     int64          `json:"takeback_max"`
	TakebackPeriod  int64          `json:"takeback_period"`
	SyncPort        int64          `json:"sync_port"`
	SyncKeyFile     string         `json:"sync_key_file"`
}

// DefaultWanFall is ha.wan_check.fall when the document does not set it (Q-HA-34, R-HA-3's keepalived `fall 3`).
const DefaultWanFall = 3

// WanFall is the number of consecutive failed WAN gateway checks that make the WAN down (ha.wan_check.fall, Q-HA-34).
func (h *Ha) WanFall() int64 {
	if h == nil || h.WanCheckFall == nil {
		return DefaultWanFall
	}
	return *h.WanCheckFall
}

type Ha struct {
	Role         string     `json:"role"`
	Link         Link       `json:"link"`
	Peer         netip.Addr `json:"peer"`
	VipWan       *Iface     `json:"vip_wan"`
	VipLan       Iface      `json:"vip_lan"`
	VipSecondary []Iface    `json:"vip_secondary"`
	// VipZones is ha.vip.zones (R-CFG-54, Q-HA-30): the VIPs of the zones after the first, by zone name, in the order written. Empty when absent.
	VipZones   map[string][]Iface `json:"vip_zones"`
	Vrid       int64              `json:"vrid"`
	SecretFile string             `json:"secret_file"`
	Preempt    bool               `json:"preempt"`
	Shared     *SharedWan         `json:"shared"`
	// SyncPort and SyncKeyFile are ha.sync_port and ha.sync_key_file of every pair (Q-HA-18): the guard's channel runs in a VIP pair too.
	// SyncKeyFile is "" in a VIP pair that has none yet (schema 1, or a schema 2 document before bootstrap names one).
	SyncPort    int64  `json:"-"`
	SyncKeyFile string `json:"-"`
	// PeerLanAddr is ha.peer_lan as a v2 document may give it without the shared WAN (R-DNSN-6); invalid when absent.
	PeerLanAddr netip.Addr `json:"-"`
	// LinkMode is ha.link (Q-HA-9, schema v2): how the pair's link is addressed. Link above is the physical HA interface, hence the name.
	LinkMode *HaLink `json:"link_mode,omitempty"` // always set: the link-local transport of every pair (Q-HA-22)
	// PeerKey is ha.peer_key (Q-HA-10): the peer's pair public key, a pre-seeded pin. "" when absent.
	PeerKey string `json:"peer_key,omitempty"`
	// Damping is ha.damping (R-HA-25, R-HA-30; schema v2): the guard's flap-damping and role-limit parameters; nil when absent (the defaults).
	Damping *HaDamping `json:"-"`
	// WanCheckFall is ha.wan_check.fall (Q-HA-34): consecutive failed WAN gateway checks before the WAN counts as down. nil when the document does not set it;
	// WanFall gives the value in force.
	WanCheckFall *int64 `json:"-"`
	// WitnessLease is ha.witness_lease (R-SW-29, schema v2, shared WAN): the lease witness's address and port; nil when absent.
	WitnessLease *WitnessLease `json:"-"`
	// Overlay is the WireGuard overlay over the link-local link (Q-HA-9 layers 2 and 3); nil unless mode linklocal.
	Overlay *LinkOverlay `json:"overlay,omitempty"`
	// Split is ha.slices with ha.mode split (R-SPLIT-1, Q-HA-48); nil otherwise. In split mode VipLan, VipWan, VipSecondary and VipZones hold every slice's VIPs, so each
	// consumer that treats them as "the addresses a client may name" (the firewall's destination match, conntrackd's ignore list) sees all of them.
	Split *Split `json:"split,omitempty"`
}

// WitnessLease is ha.witness_lease: where the pair's lease witness listens (dmzd-witness, UDP, default port 7947).
type WitnessLease struct {
	Addr netip.Addr
	Port int64
	// KeyFile is ha.witness_lease.key_file: the witness's own key, a common secret of the pair (ha-lease contract 9.7); DefaultWitnessKeyFile when the document does not name one.
	KeyFile string
	// OnUnreachable is ha.witness_lease.on_unreachable: "block" (the default: failover stays blocked while the witness is silent) or "revert" (after RevertAfter the node takes the faulted path,
	// contract ha-lease 9.1). RevertAfter is ha.witness_lease.revert_after, 10 minutes when not set.
	OnUnreachable string
	RevertAfter   time.Duration
}

// DefaultWitnessKeyFile is ha.witness_lease.key_file when the document does not set it.
const DefaultWitnessKeyFile = "/etc/dmz/ha/witness.key"

// DefaultWitnessPort is the port of dmzd-witness (internal/witness.DefaultPort).
const DefaultWitnessPort = 7947

// HaLink is ha.link (Q-HA-9): Mode is always "linklocal" (Q-HA-22: the v4 mode is gone); Kind "dedicated" or "vlan" (Vlan then set).
type HaLink struct {
	Mode                string   `json:"mode"`
	Kind                string   `json:"kind,omitempty"`
	Vlan                int64    `json:"vlan,omitempty"`
	HeartbeatInterfaces []string `json:"heartbeat_interfaces,omitempty"`
}

// LinkLocal reports whether the HA link runs in link-local mode (Q-HA-9). A nil Ha is false.
func (h *Ha) LinkLocal() bool { return h != nil && h.LinkMode != nil && h.LinkMode.Mode == "linklocal" }

func (h *Ha) IsPrimary() bool { return h.Role == "primary" }

type Bird struct {
	RouterID   netip.Addr `json:"router_id"`
	ConfigFile string     `json:"config_file"`
	LocalASN   *int64     `json:"local_asn"`
}

type Performance struct {
	Flowtable      bool   `json:"flowtable"`
	RuleCounters   bool   `json:"rule_counters"`
	TunnelCounters bool   `json:"tunnel_counters,omitempty"` // per tunnel and direction, named counters on the forward path (accounting, dmz_nft_counter_*): dmzd only, default off
	ConntrackMax   *int64 `json:"conntrack_max"`
	Queues         *int64 `json:"queues"`
	NIC            *NIC   `json:"nic,omitempty"` // Q-LINK-5: the default of every tuned device
}

type PortForward struct {
	Proto  string         `json:"proto"`
	Port   int64          `json:"port"`
	PortHi int64          `json:"port_hi,omitempty"` // a range Port-PortHi (forwarded to the same ports); 0: a single port
	To     netip.Addr     `json:"to"`
	ToPort int64          `json:"to_port"`
	WanIP  *netip.Addr    `json:"wan_ip"`
	From   []netip.Prefix `json:"from,omitempty"` // schema v2 (R-NAT-1): only these sources; nil = any source
}

// fwdHi is the top of the range on the LAN side (a range keeps its ports), 0 for a single port.
func (p PortForward) FwdHi() int64 {
	if p.PortHi == 0 {
		return 0
	}
	return p.ToPort + p.PortHi - p.Port
}

type SnatPin struct {
	Src    netip.Prefix  `json:"src"`
	WanIP  netip.Addr    `json:"wan_ip"`
	To     *netip.Prefix `json:"to,omitempty"`           // schema v2 (R-NAT-2): only destinations in this network; nil = any
	Static bool          `json:"static_ports,omitempty"` // schema v2 (R-NAT-3): keep the source port of tcp/udp (Ports, or all when empty)
	Ports  [][2]int64    `json:"ports,omitempty"`
}

// ZoneRule is a firewall.zones entry: traffic from one LAN zone to another.
type ZoneRule struct {
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Action string `json:"action"` // allow | deny
}

type Firewall struct {
	LanToWan     bool          `json:"lan_to_wan"`
	WanToLocal   []string      `json:"wan_to_local"`
	LanToLocal   []string      `json:"lan_to_local"`
	PortForwards []PortForward `json:"port_forwards"`
	AllowLockout bool          `json:"allow_lockout"`
	Snat         []SnatPin     `json:"snat"`
	Zones        []ZoneRule    `json:"zones"`
	Inbound      []Pinhole     `json:"inbound"`
	HoldSSH      string        `json:"hold_ssh"`
	HoldStrict   bool          `json:"hold_strict,omitempty"` // R-FW-42 (schema v2): the hold admits ssh only from the configured networks
	BetweenZones string        `json:"between_zones"`
	LocalPorts   []LocalPort   `json:"local_ports,omitempty"` // R-FW-41
	Publish      []Publish     `json:"publish,omitempty"`     // R-FW-47
	Nat          []NatRule     `json:"nat,omitempty"`         // R-NAT-11: first match wins; the implicit last row is `auto` for the LAN zones
	Aliases      []FwAlias     `json:"aliases,omitempty"`     // R-FW-52
	Groups       []FwGroup     `json:"groups,omitempty"`      // R-FW-53
	Rules        []FwRule      `json:"rules,omitempty"`       // R-FW-54: first match wins, per interface
}

// NatRule is a firewall.nat entry toward the WAN (R-NAT-11): From is a LAN zone or an IPv4 network (see NatSources),
// Action is auto, masquerade, snat or none, Address the source address of a snat (or of a masquerade that names one).
type NatRule struct {
	From    string      `json:"from"`
	Action  string      `json:"action"`
	Address *netip.Addr `json:"address,omitempty"`
}

// NatSources are the IPv4 networks a NatRule covers: a zone's client networks (R-NAT-7), or the network it names.
func (m *Model) NatSources(r NatRule) []netip.Prefix {
	for _, l := range m.Lans {
		if l.Zone == r.From {
			return Nets4(m.ClientNets(l))
		}
	}
	if p, err := netip.ParsePrefix(r.From); err == nil {
		return []netip.Prefix{p.Masked()}
	}
	return nil
}

// Publish is a firewall.publish entry (R-FW-47): TLS connections to WanIP on Ports go to a host's server by the name they ask for.
type Publish struct {
	WanIP netip.Addr    `json:"wan_ip"`
	Ports []int64       `json:"ports"`
	Hosts []PublishHost `json:"hosts"`
}

// PublishHost is one name (or `*.` wildcard, any depth) and its server. AcmePort 0: no Let's Encrypt checks for it.
type PublishHost struct {
	Name          string     `json:"name"`
	To            netip.Addr `json:"to"`
	ToPort        int64      `json:"to_port"`
	AcmePort      int64      `json:"acme_port,omitempty"`
	ProxyProtocol bool       `json:"proxy_protocol,omitempty"`
}

// Acme says whether port 80 is open on the address: only while one of its hosts has an acme_port.
func (e *Publish) Acme() bool {
	for _, h := range e.Hosts {
		if h.AcmePort != 0 {
			return true
		}
	}
	return false
}

// AllPorts are the ports open on the address: the TLS ports, and 80 with Acme.
func (e *Publish) AllPorts() []int64 {
	out := append([]int64{}, e.Ports...)
	if e.Acme() {
		out = append(out, 80)
	}
	return out
}

// LocalPort is a firewall.local_ports entry (R-FW-41): a tcp or udp port (PortHi > 0 for a range) opened on the firewall's own LAN interfaces.
// Zones empty means every LAN zone; From empty means any source on the interface.
type LocalPort struct {
	Proto   string         `json:"proto"`
	Port    int64          `json:"port"`
	PortHi  int64          `json:"port_hi,omitempty"`
	From    []netip.Prefix `json:"from,omitempty"`
	Zones   []string       `json:"zones,omitempty"`
	Comment string         `json:"comment,omitempty"`
}

// Rule is a VPN policy rule. Kind is lan, internet, tunnel or net; Value is the tunnel name (string) or the network (netip.Prefix).
type Rule struct {
	Action string     `json:"action"` // permit | deny
	Kind   string     `json:"kind"`
	Value  any        `json:"value"`
	Proto  *string    `json:"proto"`
	Ports  [][2]int64 `json:"ports"`
}

// Describe is the text form of R-CFG-33: `<action> <target>[ <proto>[/<ports>]]`.
func (r Rule) Describe() string {
	tgt := "lan"
	switch r.Kind {
	case "internet":
		tgt = "internet"
	case "tunnel", "net":
		tgt = fmt.Sprint(r.Value)
	}
	s := r.Action + " " + tgt
	if r.Proto != nil && *r.Proto != "" {
		s += " " + *r.Proto
		if len(r.Ports) > 0 {
			s += "/"
			for i, p := range r.Ports {
				if i > 0 {
					s += ","
				}
				if p[0] == p[1] {
					s += strconv.FormatInt(p[0], 10)
				} else {
					s += strconv.FormatInt(p[0], 10) + "-" + strconv.FormatInt(p[1], 10)
				}
			}
		}
	}
	return s
}

type Policy struct {
	Default              string      `json:"default"` // allow | deny
	Rules                []Rule      `json:"rules"`
	InboundDefault       string      `json:"inbound_default"`
	InboundRules         []Rule      `json:"inbound_rules"` // `from` stored in Rule.Kind/Value
	EgressIP             *netip.Addr `json:"egress_ip"`
	InternetAllowPrivate bool        `json:"internet_allow_private"`
}

// InternetRules are the permit rules to the internet.
func (p *Policy) InternetRules() []Rule {
	var out []Rule
	for _, r := range p.Rules {
		if r.Kind == "internet" && r.Action == "permit" {
			out = append(out, r)
		}
	}
	return out
}

func (p *Policy) HasInternet() bool { return len(p.InternetRules()) > 0 }

// InternetFull reports an unrestricted `permit internet` rule (no proto/ports).
func (p *Policy) InternetFull() bool {
	for _, r := range p.InternetRules() {
		if r.Proto == nil || *r.Proto == "" {
			return true
		}
	}
	return false
}

type Peer struct {
	Name      string         `json:"name"`
	IP        *netip.Addr    `json:"ip"`
	PublicKey string         `json:"public_key"`
	Endpoint  *string        `json:"endpoint"`
	Prefixes  []netip.Prefix `json:"prefixes"`
	Routing   string         `json:"routing"`
	BgpASN    *int64         `json:"bgp_asn"`
	BgpSource netip.Addr     `json:"bgp_source"`
	// BgpMaxPrefixes is `bgp_max_prefixes` (R-BGP-13): accepted prefixes before the session restarts; 0 is the default (1000).
	BgpMaxPrefixes int64   `json:"bgp_max_prefixes,omitempty"`
	Policy         *Policy `json:"policy"`
	Tunnel         string  `json:"tunnel"`
}

// Site reports a site-to-site peer (it has remote prefixes).
func (p *Peer) Site() bool { return len(p.Prefixes) > 0 }

// Networks are the endpoint networks of the peer: <ip>/32, then the remote prefixes (either family, R-VPN-32).
// R-VPN-4: <ip>/32 then remote_prefixes
func (p *Peer) Networks() []netip.Prefix {
	var out []netip.Prefix
	if p.IP != nil {
		out = append(out, netip.PrefixFrom(*p.IP, 32))
	}
	return append(out, p.Prefixes...)
}

// Nets4 and Nets6 split a prefix list by address family (R-VPN-32: the networks behind an endpoint are given in both families).
func Nets4(l []netip.Prefix) []netip.Prefix { return famNets(l, true) }
func Nets6(l []netip.Prefix) []netip.Prefix { return famNets(l, false) }

func famNets(l []netip.Prefix, v4 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range l {
		if p.Addr().Is4() == v4 {
			out = append(out, p)
		}
	}
	return out
}

type Tunnel struct {
	Name            string       `json:"name"`
	Namespace       string       `json:"namespace"`
	Group           string       `json:"group"` // the vpn: key it was declared under
	ListenPort      int64        `json:"listen_port"`
	Addr            Iface        `json:"addr"`
	Endpoint        *string      `json:"endpoint"`
	Dns             []netip.Addr `json:"dns"`
	ClientIsolation bool         `json:"client_isolation"`
	Isolated        bool         `json:"isolated"`
	Policy          Policy       `json:"policy"`
	Peers           []*Peer      `json:"peers"`
	IPsec           *IPsecSpec   `json:"ipsec,omitempty"` // set for an IPsec tunnel (R-IPSEC-3); such a tunnel is in Namespace.IPsec, not Namespace.Tunnels
}

// KeyDir is the directory of the tunnel's WireGuard keys.
func (t *Tunnel) KeyDir() string { return "/etc/dmz/wg/" + t.Name }

// EffectivePolicy is the peer's own policy, else the tunnel's (no merging).
func (t *Tunnel) EffectivePolicy(p *Peer) *Policy {
	if p.Policy != nil {
		return p.Policy
	}
	return &t.Policy
}

// Networks is every prefix reachable behind the tunnel (the endpoint networks, both families, R-VPN-32).
func (t *Tunnel) Networks() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range t.Peers {
		out = append(out, p.Networks()...)
	}
	return out
}

type Namespace struct {
	Name     string       `json:"name"`
	Group    string       `json:"group"`
	Transit  netip.Prefix `json:"transit"`
	Isolated bool         `json:"isolated"`
	Tunnels  []*Tunnel    `json:"tunnels"`
	IPsec    []*Tunnel    `json:"ipsec,omitempty"` // R-IPSEC-5: the IPsec tunnels delivered into the namespace (ipsec.go)
}

// HostIP is the first host of the transit /30, NsIP the second (R-CFG-40).
// R-VPN-3: host end .1, namespace end .2
func (n *Namespace) HostIP() netip.Addr { return n.Transit.Masked().Addr().Next() }
func (n *Namespace) NsIP() netip.Addr   { return n.HostIP().Next() }

// VethHost is the host end of the veth pair, VethNS the namespace end, Unit the systemd unit.
func (n *Namespace) VethHost() string { return "vh-" + n.Name }
func (n *Namespace) VethNS() string   { return "host0" }
func (n *Namespace) Unit() string     { return "dmz-vpn@" + n.Name + ".service" }

// Model is the whole resolved configuration.
// Logging is the typed `logging` section (R-LOG-13). It holds no secret: CredentialsFile is a path that Vector reads itself.
type Logging struct {
	Loki       *LokiShip `json:"loki,omitempty"` // nil: no shipping
	JournalRAM bool      `json:"journal_ram,omitempty"`
	Storage    string    `json:"storage,omitempty"` // auto, ssd, hdd, flash; empty when unset
}

// LokiShip is logging.ship.loki.
type LokiShip struct {
	URL             string            `json:"url"`
	CredentialsFile string            `json:"credentials_file,omitempty"`
	Tenant          string            `json:"tenant,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	BufferMB        int64             `json:"buffer_mb,omitempty"`
}

type Model struct {
	LocalZone     string       `json:"-"`                // host state: the zone /etc/localtime names, the TZ without time.tz (R-TIME-17, Q-TIME-2); "" for none
	Distro        string       `json:"-"`                // host state, not config (R-APPLY-3): the ID of the internal/distro family; "" is Arch
	Hostname      string       `json:"hostname"`         // one label or a full name (R-VAL-20, Q-CFG-16)
	Prompt        string       `json:"prompt,omitempty"` // "full": the login prompt shows the full name (R-CFG-65); "" or "short": the distribution's
	Wan           *Wan         `json:"wan"`
	Uplinks       []*Uplink    `json:"uplinks,omitempty"`    // R-MWAN-1
	Interfaces    []*Interface `json:"interfaces,omitempty"` // R-NET-17
	Lans          []*Lan       `json:"lans"`                 // every LAN zone, in file order; the first is the one HA, VPN and bird refer to
	Ha            *Ha          `json:"ha"`
	Bird          *Bird        `json:"bird"`
	Firewall      Firewall     `json:"firewall"`
	NflogGroup    int64        `json:"nflog_group"`
	Namespaces    []*Namespace `json:"namespaces"`
	MonitorDetail bool         `json:"monitor_detail"`
	NflogRate     *int64       `json:"nflog_rate"` // pkts/s cap on the nflog copy of drops; 0 = unlimited; nil renders no limit
	Performance   Performance  `json:"performance"`
	Logging       *Logging     `json:"logging,omitempty"` // R-LOG-13; nil when the section is absent
	LLDP          *LLDP        `json:"lldp,omitempty"`    // R-LINK-14: the top-level default; nil when absent
	Links         []NetLink    `json:"links"`
	DnsConf       DnsConf      `json:"dnsconf"`
	PD            *PD          `json:"pd,omitempty"`       // schema v2: LAN IPv6 by prefix delegation
	Time          *TimeConf    `json:"time,omitempty"`     // schema v2: the time service (R-TIME-1); nil in schema 1
	V2            bool         `json:"v2,omitempty"`       // schema_version: 2 (v2 documents own the overlay files, so disabling it removes them)
	Admin         *Admin       `json:"admin,omitempty"`    // schema v2: the admin overlay
	Routes        []Route      `json:"routes,omitempty"`   // schema v2: static routes (R-RT-1)
	Routing       *Routing     `json:"routing,omitempty"`  // schema v2: internal routing, OSPF and filters (R-RTG-1)
	Doctor        *DoctorConf  `json:"doctor,omitempty"`   // schema v2: dmzctl doctor settings (Q-NET-4, R-DOC-3)
	API           *APIConf     `json:"api,omitempty"`      // schema v2: the API's network listener (Q-API-3, R-API-14)
	DDNS          []DDNS       `json:"ddns,omitempty"`     // schema v2: dynamic DNS names (Q-DNS-11, R-DNS-25)
	DDNSOff       bool         `json:"ddns_off,omitempty"` // ddns.enabled: false: the names are kept but never sent (Q-DNS-13, R-DNS-25)

	// Sysctl is the v2 `sysctl` section (Q-CFG-4); nil when absent. The renderer does not read it yet. SysctlWarnings are the silenceable warnings and
	// SysctlAlerts the findings that do not block the apply (a dangerous key: critical for a core one), for the plan and doctor.
	Sysctl         *sysctl.Section  `json:"sysctl,omitempty"`
	SysctlWarnings []sysctl.Finding `json:"sysctl_warnings,omitempty"`
	SysctlAlerts   []sysctl.Finding `json:"sysctl_alerts,omitempty"`
	// SysctlAuto lists the concrete per-interface keys the model added for the link-local HA link (Q-HA-9); the renderer marks them.
	SysctlAuto []string `json:"sysctl_auto,omitempty"`

	// Raw is the validated document. Only code that has no model field yet (the CLI) reads it; renderers do not.
	Raw any `json:"-"`
}

// Lan0 is the first LAN zone.
func (m *Model) Lan0() *Lan { return m.Lans[0] }

// LanNetworks is every network on every LAN, without duplicates.
func (m *Model) LanNetworks() []netip.Prefix {
	var out []netip.Prefix
	for _, l := range m.Lans {
		for _, n := range l.Networks() {
			if !containsPrefix(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// IPv6On reports that the WAN, any zone or any plain interface (R-NET-17, report-167: also a dummy loopback) uses IPv6.
func (m *Model) IPv6On() bool {
	if m.PD != nil {
		return true
	}
	if m.Wan.IPv6 != nil {
		return true
	}
	for _, l := range m.Lans {
		if l.IPv6 != nil {
			return true
		}
	}
	for _, it := range m.Interfaces { // report-167: without this an interface's IPv6 address is disabled by sysctl and has no neighbour discovery
		for _, a := range it.Addrs {
			if a.Addr.Is6() {
				return true
			}
		}
	}
	return false
}

// DhcpLans are the zones Kea answers on: DHCP enabled and `dhcp` among what the zone may ask of the box (R-CFG-44).
// R-SEC-23: Kea serves only zones with dhcp enabled and dhcp in their effective to_local (its raw sockets bypass netfilter)
func (m *Model) DhcpLans() []*Lan {
	var out []*Lan
	for _, l := range m.Lans {
		svc := m.Firewall.LanToLocal
		if l.ToLocal != nil {
			svc = l.ToLocal
		}
		has := false
		for _, s := range svc {
			if s == "dhcp" {
				has = true
			}
		}
		if l.Dhcp.Enabled && has {
			out = append(out, l)
		}
	}
	return out
}

// Zone is the LAN zone of that name, or nil.
func (m *Model) Zone(name string) *Lan {
	for _, l := range m.Lans {
		if l.Zone == name {
			return l
		}
	}
	return nil
}

// Netlink is the declared link of that name, or nil.
func (m *Model) Netlink(name string) *NetLink {
	for i := range m.Links {
		if m.Links[i].Name == name {
			return &m.Links[i]
		}
	}
	return nil
}

// Tunnels lists every tunnel in namespace order.
func (m *Model) Tunnels() []*Tunnel {
	var out []*Tunnel
	for _, ns := range m.Namespaces {
		out = append(out, ns.Tunnels...)
	}
	return out
}

func (m *Model) Tunnel(name string) *Tunnel {
	for _, t := range m.Tunnels() {
		if t.Name == name {
			return t
		}
	}
	return nil
}

func (m *Model) Namespace(name string) *Namespace {
	for _, n := range m.Namespaces {
		if n.Name == name {
			return n
		}
	}
	return nil
}

// NsOf is the namespace a tunnel lives in.
func (m *Model) NsOf(t *Tunnel) *Namespace { return m.Namespace(t.Namespace) }

func (m *Model) UsesBird() bool { return m.Bird != nil }

// HAGatedPeer reports a site peer that dials its partner (Q-HA-6): under HA only the MASTER holds it. Schema v2 only: the formula's
// references (v1) combine HA and site peers and keep the peer on both nodes (docs/dev/DEVIATIONS.md).
func (m *Model) HAGatedPeer(p *Peer) bool {
	return m.Ha != nil && m.V2 && p.Site() && p.Endpoint != nil && *p.Endpoint != ""
}

// HASiteNamespaces lists the VPN namespaces that hold a gated site peer (Q-HA-6), in model order.
func (m *Model) HASiteNamespaces() []string {
	var out []string
	for _, ns := range m.Namespaces {
		found := false
		for _, t := range ns.Tunnels {
			for _, p := range t.Peers {
				found = found || m.HAGatedPeer(p)
			}
		}
		if found {
			out = append(out, ns.Name)
		}
	}
	return out
}

// WanAddresses are the primary WAN address (if static) then the secondaries.
// R-CFG-37: wan_addresses, the primary (static) then every secondary
func (m *Model) WanAddresses() []netip.Addr {
	var out []netip.Addr
	if m.Wan.Addr != nil {
		out = append(out, m.Wan.Addr.Addr)
	}
	for _, s := range m.Wan.Secondary {
		out = append(out, s.Addr)
	}
	return out
}

// NatSource is the default masquerade source: the shared WAN address under HA, else nil (plain masquerade).
func (m *Model) NatSource() *netip.Addr {
	if m.Ha != nil && m.Ha.VipWan != nil {
		a := m.Ha.VipWan.Addr
		return &a
	}
	return nil
}

// HeartbeatLL reports whether name carries the link-local heartbeat as a listed heartbeat interface (Q-HA-9): networkd must then keep the
// kernel's link-local address on it (LinkLocalAddressing=no would switch address generation off).
func (m *Model) HeartbeatLL(name string) bool {
	if m.Ha == nil || !m.Ha.LinkLocal() {
		return false
	}
	for _, n := range m.Ha.LinkMode.HeartbeatInterfaces {
		if n == name {
			return true
		}
	}
	return false
}

// ShapedInterface is the device the WAN shaper sits on (R-NET-12): the WAN interface, or with a shared WAN the physical underlay (the macvlan of the
// active node is created and removed by the HA scripts).
func (m *Model) ShapedInterface() string {
	if m.Ha != nil && m.Ha.Shared != nil {
		return m.Ha.Shared.Underlay
	}
	return m.Wan.Name
}
