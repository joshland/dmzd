// SPDX-License-Identifier: GPL-2.0-only

package anon

import (
	"net/netip"
	"strings"
	"testing"
)

func key(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

// R-CLI-42: a MAC keeps its vendor prefix unless strict, the rest is a keyed pseudonym, the same everywhere, and not the same under another key.
func TestMAC_RCLI42(t *testing.T) {
	a := New(key(1), false)
	got := a.Text("link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff and 52-54-00-12-34-56")
	if strings.Contains(got, "12:34:56") || strings.Contains(got, "12-34-56") {
		t.Errorf("the device part is still there: %s", got)
	}
	if !strings.Contains(got, "52:54:00:") || !strings.Contains(got, "52-54-00-") || !strings.Contains(got, "ff:ff:ff:ff:ff:ff") {
		t.Errorf("the vendor prefix or the broadcast address was lost: %s", got)
	}
	m1, m2 := a.Text("52:54:00:12:34:56"), a.Text("52:54:00:12:34:56")
	if m1 != m2 || m1 == "52:54:00:12:34:56" {
		t.Errorf("not stable or not changed: %s %s", m1, m2)
	}
	if b := New(key(2), false).Text("52:54:00:12:34:56"); b == m1 {
		t.Error("another key gives the same pseudonym")
	}
	s := New(key(1), true).Text("52:54:00:12:34:56")
	if strings.HasPrefix(s, "52:54:00") {
		t.Errorf("strict kept the vendor prefix: %s", s)
	}
}

// R-CLI-42: IPv4 mapping keeps what is shared: two addresses of a /24 stay in one /24, a private address stays in its private range, special
// ranges and prefix lengths are untouched, and the mapped address is not the real one.
func TestIPv4_RCLI42(t *testing.T) {
	a := New(key(3), false)
	p := func(s string) netip.Addr { return netip.MustParseAddr(a.Text(s)) }
	x, y, z := p("198.51.100.7"), p("198.51.100.200"), p("203.0.113.9")
	if x == netip.MustParseAddr("198.51.100.7") {
		t.Error("a public address was not changed")
	}
	if netip.PrefixFrom(x, 24).Masked() != netip.PrefixFrom(y, 24).Masked() {
		t.Errorf("two addresses of one /24 moved apart: %s %s", x, y)
	}
	if netip.PrefixFrom(x, 24).Masked() == netip.PrefixFrom(z, 24).Masked() {
		t.Errorf("two different /24 networks were merged: %s %s", x, z)
	}
	for _, c := range []struct{ in, within string }{{"10.20.30.40", "10.0.0.0/8"}, {"192.168.5.6", "192.168.0.0/16"}, {"172.20.1.2", "172.16.0.0/12"}, {"100.80.1.2", "100.64.0.0/10"}} {
		if g := p(c.in); !netip.MustParsePrefix(c.within).Contains(g) || g == netip.MustParseAddr(c.in) {
			t.Errorf("%s mapped to %s: want a changed address inside %s", c.in, g, c.within)
		}
	}
	for _, keep := range []string{"127.0.0.1", "0.0.0.0", "224.0.0.18", "255.255.255.255", "169.254.1.1"} {
		if g := a.Text(keep); g != keep {
			t.Errorf("%s was changed to %s", keep, g)
		}
	}
	if g := a.Text("via 10.1.2.3/24 dev x"); !strings.HasSuffix(strings.Fields(g)[1], "/24") {
		t.Errorf("the prefix length was lost: %s", g)
	}
	if b := New(key(4), false).Text("198.51.100.7"); b == x.String() {
		t.Error("another key gives the same mapping")
	}
}

// R-CLI-42: IPv6. A link-local address built from a MAC (EUI-64) maps with the MAC, so the same device is the same pseudonym in both forms;
// ::1 and multicast stay; two addresses of one /64 stay in one /64.
func TestIPv6_RCLI42(t *testing.T) {
	a := New(key(5), false)
	mac := a.Text("52:54:00:12:34:56")
	ll := a.Text("fe80::5054:ff:fe12:3456")
	if !strings.HasPrefix(ll, "fe80:") {
		t.Fatalf("link-local scope lost: %s", ll)
	}
	// the interface id of the mapped link-local address is the EUI-64 of the mapped MAC
	hw, err := parseMAC(mac)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddr("fe80::" + eui64Text(hw))
	if netip.MustParseAddr(ll) != want {
		t.Errorf("link-local %s does not follow the MAC %s (want %s)", ll, mac, want)
	}
	for _, keep := range []string{"::1", "::", "ff02::1", "ff02::1:ff12:3456"} {
		if g := a.Text(keep); g != keep {
			t.Errorf("%s was changed to %s", keep, g)
		}
	}
	x, y := netip.MustParseAddr(a.Text("2001:db8:1:2::5")), netip.MustParseAddr(a.Text("2001:db8:1:2::ffff"))
	if x == netip.MustParseAddr("2001:db8:1:2::5") || netip.PrefixFrom(x, 64).Masked() != netip.PrefixFrom(y, 64).Masked() {
		t.Errorf("mapping broke or changed nothing: %s %s", x, y)
	}
	if !strings.HasPrefix(x.StringExpanded(), "2") { // the 2000::/3 class is kept
		t.Errorf("global class lost: %s", x)
	}
}

// R-CLI-42: text that is not an address is left alone: versions, times, device names and counters.
func TestNotAnAddress_RCLI42(t *testing.T) {
	a := New(key(6), false)
	in := "kernel 7.2.15-arch1-1 at 12:34:56 on ens3-1 rx 1234567 errors 0 ratio 0.75 deadbeef cafe:babe"
	if got := a.Text(in); got != in {
		t.Errorf("changed:\n%s\n%s", in, got)
	}
}

// R-CLI-42: names registered by the collector are replaced, whole words only, whatever the case, longest first.
func TestNames_RCLI42(t *testing.T) {
	a := New(key(7), false)
	a.AddName("fw-main")
	a.AddName("fw-main.example.net")
	got := a.Text("host FW-MAIN fqdn fw-main.example.net other fw-mainly")
	if strings.Contains(strings.ToLower(got), "fw-main.example") || strings.Contains(got, "FW-MAIN") || !strings.Contains(got, "fw-mainly") {
		t.Errorf("%s", got)
	}
	if a.Text("fw-main") != a.Text("FW-MAIN") {
		t.Error("the case changes the pseudonym")
	}
}

// R-CLI-42: the leak scan names the kind of a raw identifier still in the output, never the value, and passes a clean output.
func TestLeakScan_RCLI42(t *testing.T) {
	a := New(key(8), false)
	a.AddName("secret-host")
	out := a.Text("52:54:00:12:34:56 198.51.100.7 secret-host fe80::5054:ff:fe12:3456")
	if l := a.Leaks(out); len(l) != 0 {
		t.Fatalf("a clean output leaks %v", l)
	}
	for kind, dirty := range map[string]string{"mac": out + " 52:54:00:12:34:56", "ip": out + " 198.51.100.7", "name": out + " SECRET-HOST", "ip6": out + " fe80::5054:ff:fe12:3456"} {
		want := strings.TrimSuffix(kind, "6")
		l := a.Leaks(dirty)
		if len(l) != 1 || l[0] != want {
			t.Errorf("%s: Leaks = %v, want [%s]", kind, l, want)
		}
	}
	// 198.51.100.70 is not 198.51.100.7
	if l := a.Leaks("198.51.100.70"); len(l) != 0 {
		t.Errorf("a longer number counted as a leak: %v", l)
	}
}

// R-CLI-42: a realistic `ip addr` and `ethtool` dump comes out with no raw identifier, and the structure (device names, counters, prefix lengths)
// is still there.
func TestRealisticDump_RCLI42(t *testing.T) {
	dump := `2: ens18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP
    link/ether bc:24:11:aa:bb:cc brd ff:ff:ff:ff:ff:ff
    inet 203.0.113.2/29 brd 203.0.113.7 scope global ens18
    inet 192.168.10.1/24 scope global ens19
    inet6 2001:db8:abcd::2/64 scope global
    inet6 fe80::be24:11ff:feaa:bbcc/64 scope link
driver: virtio_net firmware-version: 1.0.0 bus-info: 0000:00:12.0
rx_queue_0_packets: 123456  tx_queue_0_packets: 98765
host fw-edge-1.corp.example, gateway 203.0.113.1, peer 203.0.113.3`
	a := New(key(9), false)
	a.AddName("fw-edge-1.corp.example")
	a.AddName("fw-edge-1")
	out := a.Text(dump)
	if l := a.Leaks(out); len(l) != 0 {
		t.Fatalf("leaks %v in\n%s", l, out)
	}
	for _, raw := range []string{"bc:24:11:aa:bb:cc", "203.0.113.2", "192.168.10.1", "2001:db8:abcd", "fw-edge-1", "corp.example", "203.0.113.1"} {
		if strings.Contains(out, raw) {
			t.Errorf("%s is still in the output:\n%s", raw, out)
		}
	}
	for _, keep := range []string{"ens18", "virtio_net", "bc:24:11:", "/29", "/24", "/64", "rx_queue_0_packets: 123456", "0000:00:12.0", "ff:ff:ff:ff:ff:ff"} {
		if !strings.Contains(out, keep) {
			t.Errorf("%q was lost:\n%s", keep, out)
		}
	}
}

// TestKeepHost_RMIG22: for a configuration the last IPv4 octet, a small IPv6 host part and the host bits of a CIDR stay, and the bits before
// stay prefix-preserving, so hosts stay in their mapped networks; a network that names no site (10.0.0.0/8) stays as it is.
func TestKeepHost_RMIG22(t *testing.T) {
	a := New([]byte("0123456789abcdef0123456789abcdef"), false)
	a.KeepHost()
	host := netip.MustParseAddr(a.Text("10.77.5.1"))
	gw := netip.MustParseAddr(a.Text("198.51.100.9"))
	wan := netip.MustParseAddr(a.Text("198.51.100.10"))
	if host.As4()[3] != 1 || gw.As4()[3] != 9 || wan.As4()[3] != 10 || host.String() == "10.77.5.1" || wan.String() == "198.51.100.10" {
		t.Errorf("last octets: %v %v %v", host, gw, wan)
	}
	if netip.PrefixFrom(gw, 29).Masked() != netip.PrefixFrom(wan, 29).Masked() {
		t.Errorf("a gateway leaves its /29: %v %v", gw, wan)
	}
	for _, c := range []struct {
		in   string
		bits int
	}{{"10.77.0.0/16", 16}, {"10.77.5.0/24", 24}, {"10.77.4.0/22", 22}} {
		out := a.Text(c.in)
		p, err := netip.ParsePrefix(out)
		if err != nil || p.Bits() != c.bits || p.Masked() != p || !p.Contains(host) {
			t.Errorf("%s -> %s: a network stays a network of the same size around the host %v", c.in, out, host)
		}
	}
	if got := a.Text("10.0.0.0/8 192.168.0.0/16"); got != "10.0.0.0/8 192.168.0.0/16" {
		t.Errorf("networks that name no site stay: %q", got)
	}
	v6 := a.Text("2001:db8:4400:12::1")
	if !strings.HasSuffix(v6, "::1") || strings.HasPrefix(v6, "2001:db8:4400:12:") {
		t.Errorf("small IPv6 host part: %q", v6)
	}
	p, err := netip.ParsePrefix(a.Text("2001:db8:4400:12::/64"))
	if err != nil || p.Masked() != p || !p.Contains(netip.MustParseAddr(v6)) {
		t.Errorf("an IPv6 /64 stays a network around its host: %v %v", p, err)
	}
	if l := a.Leaks(a.Text("10.77.5.1 198.51.100.10 2001:db8:4400:12::1")); len(l) != 0 {
		t.Errorf("leaks: %v", l)
	}
	// without KeepHost (diag) nothing of this applies
	b := New([]byte("0123456789abcdef0123456789abcdef"), false)
	if b.Text("10.77.0.0/16") == a.Text("10.77.0.0/16") && b.Text("10.77.5.1") == a.Text("10.77.5.1") {
		t.Error("KeepHost changed the diag mapping")
	}
}
