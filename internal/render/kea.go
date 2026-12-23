// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// Kea DHCPv4 (R-DHCP-1 to R-DHCP-8): /etc/kea/kea-dhcp4.conf.
const (
	keaConf   = "/etc/kea/kea-dhcp4.conf"
	keaLeases = "/var/lib/kea/kea-leases4.csv"
	keaHAPort = 8000
)

func init() { Register("kea", renderKea) }

// keaHAHook is the hot-standby hook of R-DHCP-7; the peer entry named this-server-name is where the local listener binds.
func keaHAHook(m *model.Model) jobj {
	ha := m.Ha
	me, other := "dmz-primary", "dmz-secondary"
	if !ha.IsPrimary() {
		me, other = other, me
	}
	myRole, theirRole := "primary", "standby"
	if !ha.IsPrimary() {
		myRole, theirRole = "standby", "primary"
	}
	// R-SW-43, Q-HA-28 (Z): the inner addresses of the overlay once it is active (the first apply after pairing), the HA address until then.
	myAddr, peerAddr := ha.Link.Addr.Addr.String(), ha.Peer.String()
	if ha.Overlay.Active() {
		myAddr, peerAddr = "["+ha.Overlay.Self.String()+"]", "["+ha.Overlay.Peer.String()+"]"
	}
	mine := jobj{{"name", me}, {"url", fmt.Sprintf("http://%s:%d/", myAddr, keaHAPort)}, {"role", myRole}}
	theirs := jobj{{"name", other}, {"url", fmt.Sprintf("http://%s:%d/", peerAddr, keaHAPort)}, {"role", theirRole}}
	peers := []any{mine, theirs}
	if !ha.IsPrimary() {
		peers = []any{theirs, mine}
	}
	return jobj{{"library", "libdhcp_ha.so"}, {"parameters", jobj{{"high-availability", []any{jobj{
		{"this-server-name", me},
		{"mode", "hot-standby"},
		{"heartbeat-delay", 3000},
		{"max-response-delay", 10000},
		{"max-ack-delay", 5000},
		{"max-unacked-clients", 5},
		{"peers", peers},
		{"multi-threading", jobj{
			{"enable-multi-threading", true},
			{"http-dedicated-listener", true},
			{"http-listener-threads", 2},
			{"http-client-threads", 2},
		}},
	}}}}}}
}

// keaOptionData is the option-data of a zone's subnet (R-DHCP-5) or of one of its relay subnets (R-DHCP-12): router is option 3; relay, when set, replaces
// options 6, 42 and 15 with its own lists where it has them. There is no "interface" key: interfaces-config binds the LANs.
func keaOptionData(m *model.Model, l *model.Lan, router netip.Addr, relay *model.RelaySubnet) []any {
	return keaOptionDataAt(m, l, router, l.ServiceIP(), relay)
}

// keaOptionDataAt is keaOptionData with the zone's service address given: split-ha (R-SPLIT-3) hands every slice's clients that slice's VIP as router, DNS and NTP server.
func keaOptionDataAt(m *model.Model, l *model.Lan, router, svc netip.Addr, relay *model.RelaySubnet) []any {
	d := l.Dhcp
	options := []any{jobj{{"name", "routers"}, {"data", router.String()}}}
	var dns []string
	if l.Dns.Enabled {
		dns = []string{svc.String()}
		if l.Dns.AdvertisePeer && m.Ha != nil && l.Vip != nil && m.Ha.PeerLanAddr.IsValid() {
			// R-DNSN-6: the VIP, then both real LAN addresses in address order (the roles swap, so "master then backup" would differ per node)
			real := []string{l.Addr.Addr.String(), m.Ha.PeerLanAddr.String()}
			if m.Ha.PeerLanAddr.Less(l.Addr.Addr) {
				real[0], real[1] = real[1], real[0]
			}
			dns = append(dns, real...)
		}
	} else {
		for _, a := range m.Wan.Dns {
			dns = append(dns, a.String())
		}
	}
	if d.Options != nil && len(d.Options.DnsServers) > 0 { // R-DHCP-16: the zone's own option 6
		dns = addrList(d.Options.DnsServers)
	}
	if relay != nil && len(relay.DnsServers) > 0 {
		dns = nil
		for _, a := range relay.DnsServers {
			dns = append(dns, a.String())
		}
	}
	if len(dns) > 0 {
		options = append(options, jobj{{"name", "domain-name-servers"}, {"data", strings.Join(dns, ", ")}})
	}
	domain := l.Domain
	if relay != nil && relay.Domain != nil {
		domain = relay.Domain
	}
	if domain != nil && *domain != "" {
		options = append(options, jobj{{"name", "domain-name"}, {"data", *domain}})
	}
	// R-DHCP-5 (4), R-TIME-7, R-TIME-8, R-TIME-9: option 42 is the admin's own list when given (always honoured), else the service address while this zone is served
	// NTP; never the firewall's address for a zone the firewall does not serve.
	var ntp []string
	list := d.NtpServers
	if relay != nil && len(relay.NtpServers) > 0 {
		list = relay.NtpServers
	}
	for _, a := range list {
		ntp = append(ntp, a.String())
	}
	if len(ntp) == 0 && m.ServesTime(l) {
		ntp = []string{svc.String()}
	}
	if len(ntp) > 0 {
		options = append(options, jobj{{"name", "ntp-servers"}, {"data", strings.Join(ntp, ", ")}})
	}
	tftp, boot := keaBoot(d.Options, relay)
	return append(options, keaBootOptions(tftp, boot)...)
}

// keaBoot is the TFTP server and boot file of a zone's subnet or of one of its relay subnets (R-DHCP-16): the relay subnet's own, else the zone's.
func keaBoot(zone *model.DhcpOptions, relay *model.RelaySubnet) (tftp, boot string) {
	if zone != nil {
		tftp, boot = zone.TftpServer, zone.BootFile
	}
	if relay != nil && relay.TftpServer != "" {
		tftp = relay.TftpServer
	}
	if relay != nil && relay.BootFile != "" {
		boot = relay.BootFile
	}
	return tftp, boot
}

// keaBootOptions are options 66 and 67 (R-DHCP-16), each only when set.
func keaBootOptions(tftp, boot string) []any {
	var out []any
	if tftp != "" {
		out = append(out, jobj{{"name", "tftp-server-name"}, {"data", tftp}})
	}
	if boot != "" {
		out = append(out, jobj{{"name", "boot-file-name"}, {"data", boot}})
	}
	return out
}

// keaBootFields are the BOOTP header fields of a subnet or a reservation (R-DHCP-16): next-server (siaddr) when the TFTP server is an IPv4
// address, and the file field; many PXE ROMs read these and not options 66 and 67.
func keaBootFields(tftp, boot string) []jkv {
	var out []jkv
	if a, err := netip.ParseAddr(tftp); err == nil && a.Is4() {
		out = append(out, jkv{"next-server", a.String()})
	}
	if boot != "" {
		out = append(out, jkv{"boot-file-name", boot})
	}
	return out
}

// keaReservationOptions are the options a reservation overrides (R-DHCP-16), named as Kea names them.
func keaReservationOptions(o *model.DhcpOptions) []any {
	var out []any
	if len(o.DnsServers) > 0 {
		out = append(out, jobj{{"name", "domain-name-servers"}, {"data", strings.Join(addrList(o.DnsServers), ", ")}})
	}
	if o.Domain != nil && *o.Domain != "" {
		out = append(out, jobj{{"name", "domain-name"}, {"data", *o.Domain}})
	}
	if len(o.NtpServers) > 0 {
		out = append(out, jobj{{"name", "ntp-servers"}, {"data", strings.Join(addrList(o.NtpServers), ", ")}})
	}
	return append(out, keaBootOptions(o.TftpServer, o.BootFile)...)
}

// mergeOptionData is base with every option of over in place of the one of the same name, and the rest of over appended.
func mergeOptionData(base, over []any) []any {
	name := func(x any) string {
		for _, kv := range x.(jobj) {
			if kv.K == "name" {
				return kv.V.(string)
			}
		}
		return ""
	}
	out := append([]any{}, base...)
	for _, o := range over {
		replaced := false
		for i := range out {
			if name(out[i]) == name(o) {
				out[i], replaced = o, true
			}
		}
		if !replaced {
			out = append(out, o)
		}
	}
	return out
}

func addrList(as []netip.Addr) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

// keaRelaySubnet is the subnet of one relay subnet of a served zone (R-DHCP-10): its id is the network address as a number (never a zone's position id),
// the pool is its range, the router its gateway; its reservations are the zone's reservations inside it (R-DHCP-13). Kea selects it by the packet's giaddr.
func keaRelaySubnet(m *model.Model, l *model.Lan, r *model.RelaySubnet) jobj {
	o := jobj{
		{"id", int64(r.KeaID())},
		{"subnet", r.Net.String()},
		{"pools", []any{jobj{{"pool", fmt.Sprintf("%s - %s", r.Range.Lo, r.Range.Hi)}}}},
		{"option-data", keaOptionData(m, l, r.Gateway, r)},
	}
	o = append(o, keaBootFields(keaBoot(l.Dhcp.Options, r))...)
	return append(o, jkv{"reservations", keaReservations(l.Dhcp.Reservations, r.Net, nil)})
}

// keaReservations are the reservations whose address is inside net, in document order (R-DHCP-13: each goes to the subnet that holds it). With sliceOpts (split-ha,
// R-SPLIT-3) a reservation that belongs to a slice other than the zone's default carries that slice's options.
func keaReservations(rs []model.Reservation, net netip.Prefix, sliceOpts func(netip.Addr) []any) []any {
	out := []any{}
	for _, r := range rs {
		if !net.Contains(r.IP) {
			continue
		}
		e := jobj{{"hw-address", r.Mac}, {"ip-address", r.IP.String()}}
		if r.Hostname != nil && *r.Hostname != "" {
			e = append(e, jkv{"hostname", *r.Hostname})
		}
		var opts []any
		if sliceOpts != nil {
			opts = sliceOpts(r.IP)
		}
		if r.Options != nil { // R-DHCP-16: this host's own options, over the slice's
			opts = mergeOptionData(opts, keaReservationOptions(r.Options))
		}
		if opts != nil {
			e = append(e, jkv{"option-data", opts})
		}
		if r.Options != nil {
			e = append(e, keaBootFields(r.Options.TftpServer, r.Options.BootFile)...)
		}
		out = append(out, e)
	}
	return out
}

// keaSubnet is the subnet of one served zone (R-DHCP-4, R-DHCP-5).
func keaSubnet(m *model.Model, l *model.Lan, id int) jobj {
	d := l.Dhcp
	options := keaOptionData(m, l, l.ServiceIP(), nil)
	pools := []any{jobj{{"pool", fmt.Sprintf("%s - %s", d.Range.Lo, d.Range.Hi)}}}
	var sliceOpts func(netip.Addr) []any
	if m.Ha.IsSplit() {
		pools, sliceOpts = keaSplitPools(m, l, pools)
		options = withServerID(options, l.ServiceIP())
	}
	reservations := keaReservations(d.Reservations, l.Addr.Net, sliceOpts)
	o := jobj{
		{"id", id},
		{"subnet", l.Addr.Net.String()},
		{"pools", pools},
		{"option-data", options},
	}
	o = append(o, keaBootFields(keaBoot(d.Options, nil))...)
	return append(o, jkv{"reservations", reservations})
}

// keaBuild is the Kea config: one subnet per zone that has DHCP on (R-DHCP-3).
func keaBuild(m *model.Model) jobj {
	served := m.DhcpLans()
	var subnets []jobj
	leaseTime := served[0].Dhcp.LeaseTime // the server-wide valid-lifetime is the first served zone's ...
	for i, l := range served {
		sn := keaSubnet(m, l, i+1)
		if l.Dhcp.LeaseTime != leaseTime { // ... and a zone with another lease time says so on its own subnet
			sn = append(sn, jkv{"valid-lifetime", l.Dhcp.LeaseTime})
		}
		subnets = append(subnets, sn)
	}
	for _, l := range served { // R-DHCP-10: the relay subnets follow the zones' own, zone by zone, in file order; they share their zone's lease time
		for i := range l.Dhcp.RelaySubnets {
			sn := keaRelaySubnet(m, l, &l.Dhcp.RelaySubnets[i])
			if l.Dhcp.LeaseTime != leaseTime {
				sn = append(sn, jkv{"valid-lifetime", l.Dhcp.LeaseTime})
			}
			subnets = append(subnets, sn)
		}
	}
	subs := make([]any, len(subnets))
	for i, s := range subnets {
		subs[i] = s
	}
	hooks := []any{jobj{{"library", "libdhcp_lease_cmds.so"}}}
	if m.Ha != nil {
		hooks = append(hooks, keaHAHook(m))
	}
	if leasedActive(m) { // R-DNSN-7: Kea tells the lease-names daemon about every lease event
		hooks = append(hooks, jobj{{"library", "libdhcp_run_script.so"}, {"parameters", jobj{{"name", paths.KeaHookBinary}, {"sync", false}}}})
	}
	ifaces := make([]any, len(served))
	for i, l := range served {
		ifaces[i] = l.Name
	}
	conf := jobj{
		{"interfaces-config", jobj{
			{"interfaces", ifaces},
			{"dhcp-socket-type", "raw"},
			{"service-sockets-max-retries", keaSocketRetries(m)},
			{"service-sockets-retry-wait-time", 5000},
		}},
		keaControlSockets(m),
		{"lease-database", jobj{{"type", "memfile"}, {"persist", true}, {"name", keaLeases}, {"lfc-interval", 3600}}},
		{"valid-lifetime", leaseTime},
		{"authoritative", true},
		{"multi-threading", jobj{{"enable-multi-threading", true}, {"thread-pool-size", 4}, {"packet-queue-size", 1024}}},
		{"hooks-libraries", hooks},
	}
	if classes := keaSliceClasses(m, served); len(classes) > 0 {
		conf = append(conf, jkv{"client-classes", classes})
	}
	conf = append(conf, jobj{
		{"subnet4", subs},
		{"loggers", []any{jobj{{"name", "kea-dhcp4"}, {"severity", "INFO"}, {"debuglevel", 0},
			{"output_options", []any{jobj{{"output", "stdout"}}}}}}},
	}...)
	return jobj{{"Dhcp4", conf}}
}

// keaSliceClasses is one class per slice and served zone in split-ha, matching exactly the queries that name the slice's VIP as their server (R-SPLIT-3, report-148).
// Kea answers such a query only when it holds that address or finds it set on a subnet, a shared network, the globals or a class the query is in; it does not look at
// pools and reservations, where the slices' identifiers are. The node that answers DHCP holds one slice in normal operation, so without the class it offers the other
// slice's clients a lease and then ignores their REQUEST. A query that names a server of somebody else still matches nothing.
func keaSliceClasses(m *model.Model, served []*model.Lan) []any {
	if !m.Ha.IsSplit() {
		return nil
	}
	var out []any
	for _, l := range served {
		for _, s := range m.Ha.Split.Slices {
			v, ok := s.VipIn(l.Name)
			if !ok {
				continue
			}
			out = append(out, jobj{
				{"name", "dmz-slice-" + s.Name + "-" + l.Name},
				{"test", fmt.Sprintf("option[54].hex == 0x%x", v.Addr.AsSlice())},
				{"option-data", withServerID(nil, v.Addr)},
			})
		}
	}
	return out
}

// renderKea implements R-DHCP-2 (nothing served: remove the config, stop the service) and R-DHCP-3.
func renderKea(m *model.Model, p *plan.Plan) {
	keaOverlayDropinFile(m, p) // R-SW-43, report-13
	if len(m.DhcpLans()) == 0 {
		p.Own(keaConf)
		p.AddService(unit(m, "kea-dhcp4.service"), "dhcp", false, "stopped")
		return
	}
	p.AddPackage("kea")
	p.Own(keaConf)
	// root:kea 0640 is what the package's tmpfiles rule sets on every boot (a root:root file would be rewritten after each boot)
	held := keaHeldUnpaired(m)
	opts := []plan.FileOption{plan.Component("dhcp"), plan.Owner("root", fam(m).KeaGroupName()), plan.Mode(0o640), plan.Validate(fam(m).KeaCheck())}
	if !held { // a restart would start the held server for a moment
		opts = append(opts, plan.Notify("restart kea"))
	}
	p.AddFile(keaConf, jsonIndent(keaBuild(m))+"\n", opts...)
	if fam(m).AppArmor { // R-SEC-50
		p.AddFile(apparmorKea, apparmorKeaText(), plan.Component("dhcp"), plan.Mode(0o644), plan.Notify("reload apparmor", "restart kea"))
	}
	if held { // R-SW-43, Q-HA-28 (Z): no listener on the standby until the pair is paired; the primary serves alone
		p.AddService(unit(m, "kea-dhcp4.service"), "dhcp", true, "stopped")
		return
	}
	p.AddService(unit(m, "kea-dhcp4.service"), "dhcp", true, "started")
}

// keaHeldUnpaired is true for the standby of a pair that is not paired yet, on a host (Overlay.Consulted): its Kea is configured but not running, so a new
// pair answers DHCP from the primary only (Q-HA-28 option Z). The apply after pairing starts it.
func keaHeldUnpaired(m *model.Model) bool {
	if m.Ha == nil || m.Ha.IsPrimary() || m.Ha.IsSplit() { // R-SPLIT-7: both nodes of a split-ha pair answer (hot-standby over the HA address); there is no pairing step
		return false
	}
	o := m.Ha.Overlay
	return o != nil && o.Consulted && !o.Active()
}

// keaSplitPools is the pools of a zone in split-ha (R-SPLIT-3): when slices divide the zone's range, one pool per slice range, each with its slice's router, DNS and NTP
// server in its own option-data; otherwise the zone's pool as it is. The returned function gives the options of a reservation that belongs to a slice other than the
// first (the zone's default, whose VIP is the subnet's own option-data), nil for the others.
func keaSplitPools(m *model.Model, l *model.Lan, whole []any) ([]any, func(netip.Addr) []any) {
	sp := m.Ha.Split
	var pools []any
	for _, s := range sp.Slices {
		for _, r := range s.Ranges {
			if r.Zone != l.Name {
				continue
			}
			v, _ := s.VipIn(l.Name)
			pools = append(pools, jobj{{"pool", fmt.Sprintf("%s - %s", r.Range.Lo, r.Range.Hi)}, {"option-data", withServerID(keaOptionDataAt(m, l, v.Addr, v.Addr, nil), v.Addr)}})
		}
	}
	if len(pools) == 0 {
		pools = whole
	}
	return pools, func(ip netip.Addr) []any {
		s := sp.SliceOf(l.Name, ip)
		if s == sp.Slices[0] {
			return nil
		}
		v, _ := s.VipIn(l.Name)
		return withServerID(keaOptionDataAt(m, l, v.Addr, v.Addr, nil), v.Addr)
	}
}

// withServerID adds option 54, the server identifier, to a split-ha slice's option-data (R-SPLIT-12): with no node address on the LAN Kea would name whichever VIP
// it found first, and a client renews by unicast to that address; naming the slice's own VIP sends every renewal to the node that carries the slice.
func withServerID(opts []any, vip netip.Addr) []any {
	return append(opts, jobj{{"name", "dhcp-server-identifier"}, {"data", vip.String()}})
}

// keaSocketRetries is how often Kea retries opening its sockets, 5 s apart: 20 on every node, and without end in split-ha (R-SPLIT-12), where a LAN has an IPv4
// address only while the node holds a slice's VIP: a node that starts while its peer carries every slice opens its socket when it takes the first one, however late.
// Retrying stops once the socket is open; the socket is bound to the interface, so it stays usable as VIPs come and go.
func keaSocketRetries(m *model.Model) int64 {
	if m.Ha.IsSplit() {
		return 4294967295
	}
	return 20
}

// keaControlSockets is the control socket entry of R-DHCP-3: Kea 3's "control-sockets" list, or the one "control-socket" map of a Kea 2.x build
// (Debian 13's 2.6.3 refuses the list as an unexpected keyword).
func keaControlSockets(m *model.Model) jkv {
	s := jobj{{"socket-type", "unix"}, {"socket-name", fam(m).KeaSocket()}}
	if fam(m).KeaOneControlSocket {
		return jkv{"control-socket", s}
	}
	return jkv{"control-sockets", []any{s}}
}
