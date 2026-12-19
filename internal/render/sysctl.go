// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/nicfeat"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

func init() { Register("sysctl", renderSysctl) }

// sysctlOptInt prints an optional integer as Python prints it (None when absent).
func sysctlOptInt(v *int64) string {
	if v == nil {
		return "None"
	}
	return fmt.Sprint(*v)
}

func sysctlB(b bool) int {
	if b {
		return 1
	}
	return 0
}

// renderSysctl: kernel settings, modules and the NIC tuning unit (R-NET sysctl, R-V6 on/off, R-HA, R-SW-3).
func renderSysctl(m *model.Model, p *plan.Plan) {
	bird := m.Wan.Mode == "bird"
	for _, l := range m.Lans {
		if l.Mode == "bird" {
			bird = true
		}
	}
	for _, t := range m.Tunnels() {
		for _, pe := range t.Peers {
			if pe.Routing == "bird" {
				bird = true
			}
		}
	}
	rp := 1
	if bird {
		rp = 2
	}
	lines := []string{
		"# dmzd.",
		"net.ipv4.ip_forward = 1",
		fmt.Sprintf("net.ipv4.conf.all.rp_filter = %d", rp),
		fmt.Sprintf("net.ipv4.conf.default.rp_filter = %d", rp),
		"net.ipv4.conf.all.accept_redirects = 0",
		"net.ipv4.conf.default.accept_redirects = 0",
		"net.ipv4.conf.all.send_redirects = 0",
		"net.ipv4.conf.all.accept_source_route = 0",
		"net.ipv4.icmp_echo_ignore_broadcasts = 1",
		"net.ipv4.tcp_syncookies = 1",
	}
	if m.IPv6On() {
		lines = append(lines,
			"# IPv6 is on in at least one zone: forward it, never take router advertisements on the LANs (networkd handles the WAN's),",
			"# and keep temporary addresses off on the gateway itself",
			"# explicit zeros: a box that ran a v4-only config had them set to 1 and sysctl --system does not undo that",
			"net.ipv6.conf.all.disable_ipv6 = 0",
			"net.ipv6.conf.default.disable_ipv6 = 0",
			"net.ipv6.conf.all.forwarding = 1",
			"net.ipv6.conf.default.accept_ra = 0",
			"net.ipv6.conf.all.accept_redirects = 0",
			"net.ipv6.conf.default.accept_redirects = 0",
			"net.ipv6.conf.all.use_tempaddr = 0",
			"net.ipv6.conf.default.use_tempaddr = 0")
	} else {
		lines = append(lines,
			"# IPv6 is out of scope for v1: keep the box from answering on it.",
			"net.ipv6.conf.all.disable_ipv6 = 1",
			"net.ipv6.conf.default.disable_ipv6 = 1")
	}
	lines = append(lines,
		"# conntrack accounting/timestamps cost CPU on every packet: only on in monitor",
		"# mode (monitor.detail, or `dmzctl monitor on` until the next reboot/apply)",
		fmt.Sprintf("-net.netfilter.nf_conntrack_acct = %d", sysctlB(m.MonitorDetail)),
		fmt.Sprintf("-net.netfilter.nf_conntrack_timestamp = %d", sysctlB(m.MonitorDetail)),
		"# forwarding throughput",
		"net.core.netdev_max_backlog = 5000",
		"net.core.netdev_budget = 600",
		"net.core.netdev_budget_usecs = 8000",
		"net.netfilter.nf_conntrack_max = "+sysctlOptInt(m.Performance.ConntrackMax))
	if m.Ha == nil {
		lines = append(lines,
			"# a stray ACK must not create conntrack state (no mid-stream pickup): it is then INVALID and dropped",
			"-net.netfilter.nf_conntrack_tcp_loose = 0")
	} else {
		lines = append(lines,
			// R-SEC-17: no global ip_nonlocal_bind; tcp_be_liberal for synced mid-stream connections
			"net.ipv4.ip_nonlocal_bind = 0", "net.ipv6.ip_nonlocal_bind = 0",
			"# connections synced by conntrackd arrive mid-stream on the new master (this also lets out-of-window",
			"# segments through as valid: the price of picking up synced flows, SECURITY-REVIEW SR-017)",
			"-net.netfilter.nf_conntrack_tcp_be_liberal = 1",
			"# an explicit 1 (mid-stream pickup): a node that ran a single-node config keeps the 0 until reboot otherwise, and",
			"# then every flow conntrackd flushes at its start turns INVALID and is dropped (rig run 99: the runner lost CI)",
			"-net.netfilter.nf_conntrack_tcp_loose = 1")
	}
	if m.Ha != nil && m.Ha.Shared != nil {
		sh := m.Ha.Shared
		lines = append(lines,
			"# shared WAN port (ha.wan.shared): no IPv6 on the underlay or on the shared device",
			fmt.Sprintf("-net.ipv6.conf.%s.disable_ipv6 = 1", sh.Underlay),
			fmt.Sprintf("-net.ipv6.conf.%s.disable_ipv6 = 1", m.Wan.Name))
		// R-SW-16: no ARP flux on the underlay and the shared device
		for _, d := range []string{sh.Underlay, m.Wan.Name} {
			lines = append(lines,
				fmt.Sprintf("-net.ipv4.conf.%s.arp_ignore = 1", d),
				fmt.Sprintf("-net.ipv4.conf.%s.arp_announce = 2", d),
				fmt.Sprintf("-net.ipv4.conf.%s.arp_filter = 1", d))
		}
	}
	if members := m.Members(); members != nil { // R-MWAN-4
		lines = append(lines,
			"# multi-WAN: a reply pinned to another uplink is no spoof, and the reverse-path lookup uses the packet's mark",
			"net.ipv4.conf.all.src_valid_mark = 1")
		for _, x := range members {
			lines = append(lines, fmt.Sprintf("-net.ipv4.conf.%s.rp_filter = 2", x.Name))
		}
	}
	lines = sysctlSection(m, lines)
	p.AddFile("/etc/sysctl.d/90-dmz.conf", strings.Join(lines, "\n"), plan.Component("network"), plan.Notify("reload sysctl"))
	mods := []string{"nf_conntrack", "nf_nat", "nft_log", "nfnetlink_log"}
	if len(m.Tunnels()) > 0 {
		mods = append(mods, "wireguard", "veth")
	}
	if len(m.IPsecTunnels()) > 0 { // R-IPSEC-6: the XFRM interface and ESP
		if len(m.Tunnels()) == 0 {
			mods = append(mods, "veth")
		}
		mods = append(mods, "xfrm_interface", "esp4")
	}
	if m.Wan.IPv6 != nil && m.Wan.IPv6.Mode == "tunnel" {
		mods = append(mods, "sit", "tunnel4")
	}
	// R-NET-9
	p.AddFile("/etc/modules-load.d/dmz.conf", "# dmzd.\n"+strings.Join(mods, "\n"), plan.Component("network"))
	p.Own("/etc/sysctl.d/90-dmz.conf", "/etc/modules-load.d/dmz.conf")
	// R-NET-8
	p.AddPackage("wireguard-tools")
	p.AddPackage("conntrack-tools")
	sysctlNicTune(m, p)
}

// sysctlSection applies the v2 `sysctl` section to the renderer's lines (Q-CFG-4): admin values replace the value of a line the renderer
// already writes, the other catalogue tunables follow as explicit values or defaults, then the per-interface keys, and the dangerous
// keys come last so they win in sysctl.d. A model without a section (v1) returns the lines untouched.
func sysctlSection(m *model.Model, lines []string) []string {
	s := m.Sysctl
	if s == nil || (len(s.Tuning) == 0 && len(s.Interfaces) == 0 && len(s.Dangerous) == 0) {
		return lines
	}
	val := func(v any) string {
		if b, ok := v.(bool); ok {
			return fmt.Sprint(sysctlB(b))
		}
		return fmt.Sprint(v)
	}
	var tun, ifs, dang []sysctl.Setting
	for _, st := range sysctl.Effective(*s, nil) {
		_, ifn, _ := sysctl.Lookup(st.Key)
		switch {
		case st.Source == "dangerous":
			dang = append(dang, st)
		case ifn != "":
			ifs = append(ifs, st)
		default:
			tun = append(tun, st)
		}
	}
	// keys the renderer writes today: an admin value replaces the line's value, the line keeps its place.
	written := map[string]bool{}
	for i, l := range lines {
		k, _, ok := strings.Cut(l, " = ")
		if !ok || strings.HasPrefix(l, "#") {
			continue
		}
		k = strings.TrimPrefix(k, "-")
		written[k] = true
		for _, st := range tun {
			if st.Key != k || st.Source != "admin" {
				continue
			}
			if m.MonitorDetail && (k == "net.netfilter.nf_conntrack_acct" || k == "net.netfilter.nf_conntrack_timestamp") {
				continue // monitor.detail wins where it applies (Q-CFG-4)
			}
			lines[i] = l[:strings.Index(l, " = ")+3] + val(st.Value)
		}
	}
	var blk []string
	for _, st := range tun {
		e, _, _ := sysctl.Lookup(st.Key)
		if written[st.Key] || e.Group == sysctl.Critical {
			continue
		}
		blk = append(blk, fmt.Sprintf("-%s = %s", st.Key, val(st.Value)))
	}
	if len(blk) > 0 {
		lines = append(lines, "# sysctl section (Q-CFG-4): tunable keys, the admin's value or the catalogue default, written every time so removing an entry restores it")
		lines = append(lines, blk...)
	}
	if len(ifs) > 0 {
		lines = append(lines, "# sysctl section (Q-CFG-4): per-interface keys; the leading - because the interface may not exist yet")
		auto := map[string]bool{}
		for _, k := range m.SysctlAuto {
			auto[k] = true
		}
		for _, st := range ifs {
			if auto[st.Key] {
				lines = append(lines, "# automatic for the link-local HA link (Q-HA-9); set it under sysctl.interfaces to override")
			}
			lines = append(lines, fmt.Sprintf("-%s = %s", st.Key, val(st.Value)))
		}
	}
	if len(dang) > 0 {
		lines = append(lines, "# dangerous overrides (Q-CFG-4): the admin takes the risk; these override the renderer")
		for _, st := range dang {
			lines = append(lines, fmt.Sprintf("-%s = %s", strings.TrimPrefix(st.Key, "-"), val(st.Value)))
		}
	}
	return lines
}

// sysctlNicTune is the oneshot unit with multiqueue and the NIC features and rings of the forwarding NICs (R-NET-10, R-NET-16); every call is best
// effort.
func sysctlNicTune(m *model.Model, p *plan.Plan) {
	first := m.Wan.Name
	if m.Ha != nil && m.Ha.Shared != nil {
		first = m.Ha.Shared.Underlay // the shared device does not exist at boot
	}
	devs := []string{first}
	for _, l := range m.Lans {
		devs = append(devs, l.Name)
	}
	for _, u := range m.Uplinks { // R-NET-10, R-MWAN-3: an uplink forwards like the WAN
		devs = append(devs, u.Name)
	}
	// R-NET-16: a declared ethernet link with its own nic block is tuned too (a bond member, a spare port), after the WAN and LAN devices
	own := map[string]*model.NIC{}
	for i := range m.Links {
		l := &m.Links[i]
		if l.Kind != "ethernet" || l.NIC == nil {
			continue
		}
		own[l.Name] = l.NIC
		if !slices.Contains(devs, l.Name) {
			devs = append(devs, l.Name)
		}
	}
	var cmds, units []string
	q := m.Performance.Queues
	for _, d := range devs {
		if q != nil && *q != 0 {
			cmds = append(cmds, fmt.Sprintf("-%s -L %s combined %d", sbin(m, "ethtool"), d, *q))
		}
		cmds = append(cmds, "-/usr/bin/dmzctl ifconfig tune "+d+nicSettings(m.Performance.NIC.Merge(own[d])))
		units = append(units, "sys-subsystem-net-devices-"+d+".device")
	}
	u := []string{"# dmzd.", "[Unit]",
		"Description=dmz NIC tuning (queues, features, rings)",
		"Before=network.target",
		"After=" + unitEsc(strings.Join(units, " ")),
		"Wants=" + unitEsc(strings.Join(units, " ")),
		"", "[Service]", "Type=oneshot", "RemainAfterExit=yes",
		"NoNewPrivileges=yes", "ProtectHome=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes"}
	for _, c := range cmds {
		u = append(u, "ExecStart="+unitEsc(c))
	}
	u = append(u, "", "[Install]", "WantedBy=multi-user.target")
	// R-NET-10: the NIC tuning unit
	p.AddFile("/etc/systemd/system/dmz-nic-tune.service", strings.Join(u, "\n"), plan.Component("network"),
		plan.Notify("daemon-reload", "restart dmz-nic-tune"))
	p.AddPackage("ethtool")
	p.AddService("dmz-nic-tune.service", "network", true, "started")
	p.Own("/etc/systemd/system/dmz-nic-tune.service")
}

// nicSettings is the SETTING arguments of `dmzctl ifconfig tune` for one device's effective nic block: the fixed list's features in order
// (rx-udp-gro-forwarding on unless set off, as dmzd always did), then the rings.
func nicSettings(n model.NIC) string {
	var b strings.Builder
	for _, f := range nicfeat.List {
		v, ok := n.Set[f.Key]
		if !ok && f.Key == "rx_udp_gro_forwarding" {
			v, ok = true, true
		}
		if ok {
			b.WriteString(" " + f.Short + "=" + map[bool]string{true: "on", false: "off"}[v])
		}
	}
	if n.RingRX != nil {
		fmt.Fprintf(&b, " ring-rx=%d", *n.RingRX)
	}
	if n.RingTX != nil {
		fmt.Fprintf(&b, " ring-tx=%d", *n.RingTX)
	}
	return b.String()
}
