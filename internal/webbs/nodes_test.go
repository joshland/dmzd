// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// R-WEB-26: the named peers get the default port, a host name is resolved, this machine's own addresses and duplicates are dropped, and a bad entry is reported.
func TestNodes_RWEB26_ExplicitPeersSkipThisNode(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fe80::2")}
	resolve := func(h string) ([]netip.Addr, error) {
		if h == "fw-b.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.3")}, nil
		}
		if h == "me.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		}
		return nil, errors.New("no such host")
	}
	peers, bad := explicitPeers([]string{
		"10.0.0.3", "10.0.0.2", "10.0.0.9:9000", "fe80::9%ens19", "[2001:db8::7]:8446", "fw-b.example", "me.example", "10.0.0.3", "nohost.invalid", "", "10.0.0.5:99999", "fe80::2%ens19",
	}, own, resolve)
	var got []string
	for _, p := range peers {
		got = append(got, p.Addr)
	}
	want := []string{"10.0.0.3:8445", "10.0.0.9:9000", "[fe80::9%ens19]:8445", "[2001:db8::7]:8446"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("peers = %q, want %q", got, want)
	}
	if len(bad) != 2 {
		t.Errorf("unreadable entries = %q, want the unresolvable name and the bad port", bad)
	}
	for _, p := range peers {
		if p.FP != "" || p.Name == "" {
			t.Errorf("a named peer has no announced certificate and shows its address as its name: %+v", p)
		}
	}
}

// R-WEB-26: the search returns the named peers without a UDP search, even with no interface to search on.
func TestNodes_RWEB26_SearchListsExplicitNodes(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), PairListen: "127.0.0.1:0", PairNodes: []string{"192.0.2.7"}})
	if err != nil {
		t.Fatal(err)
	}
	found, err := s.Pairing().Search(context.Background())
	if err != nil || len(found) != 1 || found[0].Addr != "192.0.2.7:8445" {
		t.Fatalf("found %+v, err %v", found, err)
	}
}

// R-WEB-26: a named peer is paired with the same code and proof as a found one.
func TestNodes_RWEB26_PairsThroughAnExplicitAddress(t *testing.T) {
	b := startPairNode(t, "fw2", "bbbb3333")
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), PairListen: "127.0.0.1:0", PairName: "fw1"})
	if err != nil {
		t.Fatal(err)
	}
	// b is on this machine's loopback, which explicitPeers rightly counts as this machine's own address: hand the entry over as parsed
	s.Pairing().nodes = []Peer{{Name: b.addr, Addr: b.addr}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := s.Pairing().Start(ctx); err != nil {
		t.Fatal(err)
	}
	found, _ := s.Pairing().Search(ctx)
	if len(found) != 1 {
		t.Fatalf("found %+v", found)
	}
	if _, err := s.Pairing().ConnectPeer(ctx, found[0], "wrong123"); err == nil {
		t.Fatal("a wrong code paired")
	}
	l, err := s.Pairing().ConnectPeer(ctx, found[0], "bbbb3333")
	if err != nil || l.Info.Name != "fw2" {
		t.Fatalf("link %+v, err %v", l, err)
	}
}

// R-WEB-26: the address the pairing channel listens on when peers are named: the page's network address on the pairing port; nothing for loopback.
func TestNodes_RWEB26_ListenerFollowsTheNodes(t *testing.T) {
	for _, tc := range []struct{ listen, want string }{
		{"10.76.2.221:8444", "10.76.2.221:8445"},
		{"0.0.0.0:8444", "0.0.0.0:8445"},
		{"[2001:db8::1]:8444", "[2001:db8::1]:8445"},
		{"127.0.0.1:8444", ""},
		{"[::1]:8444", ""},
	} {
		if got := nodeListenAddr(tc.listen); got != tc.want {
			t.Errorf("nodeListenAddr(%q) = %q, want %q", tc.listen, got, tc.want)
		}
	}
}

// R-WEB-19: a node with several NICs on one link can answer from a link-local address that is not the one its pairing channel listens on (rig feedback,
// 2026-11-18: "connection refused" on the address the answer came from). The answer therefore names the address the channel listens on, and the peer is
// reached there; a name that is not a link-local address is not followed, and without one the source address is used as before.
func TestDiscover_RWEB19_TheAnnouncedListenAddressWins(t *testing.T) {
	from := func(ip string) *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(ip), Zone: "ens19"} }
	for _, tc := range []struct {
		name string
		a    announce
		src  *net.UDPAddr
		want string
		ok   bool
	}{
		{"announced address", announce{V: pairVersion, Name: "dmzd-0", Port: 8445, FP: "aa", LL: "fe80::be24:11ff:fe00:39a8"}, from("fe80::be24:11ff:fe75:4a44"), "[fe80::be24:11ff:fe00:39a8%ens19]:8445", true},
		{"no announced address (an older peer)", announce{V: pairVersion, Name: "dmzd-0", Port: 8445, FP: "aa"}, from("fe80::1"), "[fe80::1%ens19]:8445", true},
		{"a global address is not followed", announce{V: pairVersion, Name: "x", Port: 8445, FP: "aa", LL: "2001:db8::1"}, from("fe80::1"), "[fe80::1%ens19]:8445", true},
		{"garbage is not followed", announce{V: pairVersion, Name: "x", Port: 8445, FP: "aa", LL: "not-an-address"}, from("fe80::1"), "[fe80::1%ens19]:8445", true},
		{"a source that is not link-local", announce{V: pairVersion, Name: "x", Port: 8445, FP: "aa"}, from("2001:db8::9"), "", false},
		{"no certificate", announce{V: pairVersion, Name: "x", Port: 8445}, from("fe80::1"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := peerFromAnswer(tc.a, tc.src, "ownfp")
			if ok != tc.ok || (ok && p.Addr != tc.want) {
				t.Errorf("got %+v, %v; want %q, %v", p, ok, tc.want, tc.ok)
			}
			if ok && p.Iface != "ens19" {
				t.Errorf("iface = %q", p.Iface)
			}
		})
	}
	if _, ok := peerFromAnswer(announce{V: pairVersion, Port: 8445, FP: "ownfp"}, from("fe80::1"), "ownfp"); ok {
		t.Error("this node's own answer is a peer")
	}
}

// R-WEB-34: --node addresses are matched to interfaces: an own address, an address on a connected network, a zoned link-local one; others are not.
func TestNodes_RWEB34_AddressesMatchInterfaces(t *testing.T) {
	ifs := []IfaceAddrs{
		{Name: "ens18", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")}},
		{Name: "ens19", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.5.9/24"), netip.MustParsePrefix("fe80::9/64")}},
	}
	got := MatchNodeIfaces([]string{"10.0.0.2", "10.0.0.3:8445", "fe80::1%ens19", "172.16.0.1", "peer.example"}, ifs)
	want := []struct {
		iface string
		own   bool
	}{{"ens18", true}, {"ens18", false}, {"ens19", false}}
	if len(got) != len(want) {
		t.Fatalf("matches = %+v", got)
	}
	for i, w := range want {
		if got[i].Iface != w.iface || got[i].Own != w.own {
			t.Errorf("match %d = %+v, want %+v", i, got[i], w)
		}
	}
	if d := DescribeMatch(got[0]); !strings.Contains(d, "interface match found") || !strings.Contains(d, "ens18") {
		t.Errorf("description %q", d)
	}
}
