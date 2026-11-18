// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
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
