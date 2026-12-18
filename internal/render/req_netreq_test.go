// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-NET-4
func TestSharedWan_RNET4_Files(t *testing.T) {
	const net = "/etc/systemd/network/"
	p := rqPlan(t, "gateway-ha-shared-wan-lab", "")
	if got := rqFile(t, p, net+"10-dmz-wan.link"); !strings.Contains(got, "[Match]\nMACAddress=aa:bb:cc:dd:ee:01\nType=!vlan bridge bond\n\n[Link]\nName=uplink0\n") {
		t.Errorf("underlay link: %s", got)
	}
	want := "[Match]\nName=uplink0\n\n[Network]\nAddress=10.77.5.160/24\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nLLDP=no\nEmitLLDP=no\nConfigureWithoutCarrier=yes\n\n" +
		"[Route]\nGateway=10.77.5.1\nMetric=1000\n\n[Route]\nDestination=10.77.0.0/16\nGateway=10.77.5.1\n\n[Route]\nDestination=172.16.77.0/24\nGateway=10.77.5.1\n\n[Link]\nRequiredForOnline=no\n"
	if got := rqFile(t, p, net+"10-dmz-wan.network"); !strings.HasSuffix(got, want) {
		t.Errorf("underlay network:\n%s", got)
	}
	if got := rqFile(t, p, net+"10-dmz-wan-shared.network"); !strings.HasSuffix(got, "[Match]\nName=wan0\n\n[Link]\nUnmanaged=yes\n") {
		t.Errorf("shared device: %s", got)
	}
	q := rqPlan(t, "gateway-ha-shared-wan", "")
	got := rqFile(t, q, net+"10-dmz-wan.network")
	if strings.Contains(got, "Address=") || strings.Contains(got, "[Route]") || strings.Contains(got, "DHCP") || !strings.Contains(got, "[Match]\nName=wan0p\n") {
		t.Errorf("plain underlay network: %s", got)
	}
}

// R-NET-5
func TestLanZones_RNET5(t *testing.T) {
	const net = "/etc/systemd/network/"
	p := rqPlan(t, "gateway-multi-lan", "")
	if f := p.File(net + "10-dmz-lan.network"); f == nil || !strings.Contains(f.Content, "[Match]\nName=v20\n") {
		t.Errorf("zone 0 keeps the v1 file name: %+v", f)
	}
	g := rqFile(t, p, net+"10-dmz-lan-guest.network")
	for _, l := range []string{"Name=v30", "Address=10.30.0.1/24", "ConfigureWithoutCarrier=yes", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "RequiredForOnline=no"} {
		if !strings.Contains(g, l+"\n") {
			t.Errorf("guest zone lacks %s", l)
		}
	}
	if strings.Contains(g, "IPv6SendRA") {
		t.Error("RA sent without ipv6")
	}
	v6 := rqFile(t, rqPlan(t, "gateway-ipv6", ""), net+"10-dmz-lan.network")
	rqOrder(t, "ipv6 zone", v6, "Address=10.20.0.1/24\n", "Address=2001:db8:20::1/64\n", "ConfigureWithoutCarrier=yes\n", "LinkLocalAddressing=ipv6\n", "IPv6AcceptRA=no\n", "IPv6SendRA=yes\n", "[IPv6SendRA]", "[IPv6Prefix]", "[Link]\nRequiredForOnline=no")
	ha := rqFile(t, rqPlan(t, "gateway-ha-vpn", ""), net+"10-dmz-lan.network")
	if strings.Contains(ha, "IPv6SendRA=yes") {
		t.Error("RA with HA")
	}
}

// R-NET-7
func TestSysctl_RNET7(t *testing.T) {
	const f = "/etc/sysctl.d/90-dmz.conf"
	std := rqFile(t, rqPlan(t, "gateway-standalone", ""), f)
	rqOrder(t, "base", std, "# dmzd.\n", "net.ipv4.ip_forward = 1\n", "net.ipv4.conf.all.rp_filter = 1\n", "net.ipv4.conf.default.rp_filter = 1\n",
		"net.ipv4.conf.all.accept_redirects = 0\n", "net.ipv4.conf.default.accept_redirects = 0\n", "net.ipv4.conf.all.send_redirects = 0\n",
		"net.ipv4.conf.all.accept_source_route = 0\n", "net.ipv4.icmp_echo_ignore_broadcasts = 1\n", "net.ipv4.tcp_syncookies = 1\n", "net.ipv6.conf.all.disable_ipv6 = 1\n")
	if bird := rqFile(t, rqPlan(t, "gateway-bird-ha", ""), f); !strings.Contains(bird, "net.ipv4.conf.all.rp_filter = 2\n") || !strings.Contains(bird, "net.ipv4.conf.default.rp_filter = 2\n") {
		t.Error("bird does not loosen rp_filter")
	}
	v6 := rqFile(t, rqPlan(t, "gateway-ipv6", ""), f)
	rqOrder(t, "ipv6 block", v6, "net.ipv4.tcp_syncookies = 1\n", "net.ipv6.conf.all.disable_ipv6 = 0\n", "net.ipv6.conf.default.disable_ipv6 = 0\n", "net.ipv6.conf.all.forwarding = 1\n", "net.ipv6.conf.default.accept_ra = 0\n")
	if strings.Contains(v6, "disable_ipv6 = 1\n") {
		t.Error("ipv6 left disabled")
	}
	if p := rqPlan(t, "gateway-standalone", ""); p.File(f).Mode != 0o644 || p.File(f).Component != "network" || strings.Join(p.File(f).Notify, ",") != "reload sysctl" {
		t.Errorf("%+v", p.File(f))
	}
}

// R-NET-10
func TestNicTune_RNET10(t *testing.T) {
	const u = "/etc/systemd/system/dmz-nic-tune.service"
	p := rqPlan(t, "gateway-standalone", "")
	got := rqFile(t, p, u)
	for _, w := range []string{"Description=dmz NIC tuning (queues, features, rings)\n", "Before=network.target\n",
		"After=sys-subsystem-net-devices-wan0.device sys-subsystem-net-devices-lan0.device\n", "Wants=sys-subsystem-net-devices-wan0.device sys-subsystem-net-devices-lan0.device\n",
		"Type=oneshot\nRemainAfterExit=yes\nNoNewPrivileges=yes\nProtectHome=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n",
		"ExecStart=-/usr/bin/dmzctl ifconfig tune wan0 rx-udp-gro-forwarding=on\nExecStart=-/usr/bin/dmzctl ifconfig tune lan0 rx-udp-gro-forwarding=on\n", "[Install]\nWantedBy=multi-user.target\n"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(got, "ethtool -L") {
		t.Error("queues set without performance.queues")
	}
	q := rqFile(t, rqPlan(t, "gateway-ha-vpn", "\nperformance:\n  queues: 4\n"), u)
	rqOrder(t, "queues", q, "ethtool -L wan0 combined 4\n", "ifconfig tune wan0 rx-udp-gro-forwarding=on\n", "ethtool -L lan0 combined 4\n", "ifconfig tune lan0 rx-udp-gro-forwarding=on\n")
	if strings.Contains(q, "ha0") {
		t.Error("the HA interface is tuned")
	}
	sw := rqFile(t, rqPlan(t, "gateway-ha-shared-wan", ""), u)
	if !strings.Contains(sw, "ifconfig tune wan0p ") || strings.Contains(sw, "ifconfig tune wan0 ") {
		t.Errorf("shared WAN tunes the wrong device:\n%s", sw)
	}
	ml := rqFile(t, rqPlan(t, "gateway-multi-lan", ""), u)
	rqOrder(t, "multi", ml, "ifconfig tune wan0 ", "ifconfig tune v20 ", "ifconfig tune v30 ")
	if f := p.File(u); f.Component != "network" || strings.Join(f.Notify, ",") != "daemon-reload,restart dmz-nic-tune" {
		t.Errorf("%+v", f)
	}
}

// R-NET-16, Q-LINK-5: performance.nic is the default of every tuned device, a declared ethernet link's nic block wins for it, and a declared link
// with its own block is tuned even when it is no WAN or LAN device (the bond members of gateway-dns-site); the features come in the fixed list's
// order, rx-udp-gro-forwarding stays on unless set off, then the rings.
func TestNicTune_RNET16_Features(t *testing.T) {
	const u = "/etc/systemd/system/dmz-nic-tune.service"
	got := rqFile(t, rqPlan(t, "gateway-dns-site", ""), u)
	for _, w := range []string{
		"ExecStart=-/usr/bin/dmzctl ifconfig tune wan0 lro=off rx-udp-gro-forwarding=on\n",
		"ExecStart=-/usr/bin/dmzctl ifconfig tune v20 lro=off rx-udp-gro-forwarding=on\n",
		"ExecStart=-/usr/bin/dmzctl ifconfig tune eth-a tso=off lro=off rx-udp-gro-forwarding=on ring-rx=4096 ring-tx=4096\n",
		"ExecStart=-/usr/bin/dmzctl ifconfig tune eth-b tso=off lro=off rx-udp-gro-forwarding=on\n",
		"sys-subsystem-net-devices-eth-a.device",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "ifconfig tune bond0") {
		t.Error("a bond is tuned: only ethernet links take a nic block")
	}
	off := rqFile(t, rqPlan(t, "gateway-standalone", "\nperformance:\n  nic: {rx_udp_gro_forwarding: false, gro: true}\n"), u)
	if !strings.Contains(off, "ifconfig tune wan0 gro=on rx-udp-gro-forwarding=off\n") {
		t.Errorf("rx_udp_gro_forwarding: false not honoured:\n%s", off)
	}
}
