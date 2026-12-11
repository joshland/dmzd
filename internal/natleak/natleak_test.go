// SPDX-License-Identifier: GPL-2.0-only

package natleak

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// A `conntrack -L -o extended` table of a box with lan_nets 10.20.0.0/24 and 10.30.0.0/24, WAN wan0 203.0.113.2, a WireGuard tunnel to 10.99.0.0/24.
const table = `ipv4     2 udp      17 29 src=10.20.0.50 dst=198.51.100.7 sport=51820 dport=51820 [UNREPLIED] src=198.51.100.7 dst=10.20.0.50 sport=51820 dport=51820 mark=0 use=1
ipv4     2 udp      17 29 src=10.20.0.51 dst=198.51.100.7 sport=40000 dport=53 src=198.51.100.7 dst=203.0.113.2 sport=53 dport=40000 mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=10.30.0.9 dst=192.0.2.80 sport=50001 dport=443 src=192.0.2.80 dst=10.30.0.9 sport=443 dport=50001 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=10.20.0.52 dst=192.0.2.80 sport=50002 dport=443 src=192.0.2.80 dst=203.0.113.2 sport=443 dport=50002 [ASSURED] mark=0 use=1
ipv4     2 icmp     1 29 src=10.20.0.53 dst=192.0.2.1 type=8 code=0 id=7 src=192.0.2.1 dst=10.20.0.53 type=0 code=0 id=7 mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=10.20.0.54 dst=10.30.0.9 sport=50003 dport=22 src=10.30.0.9 dst=10.20.0.54 sport=22 dport=50003 [ASSURED] mark=0 use=1
ipv4     2 udp      17 29 src=10.20.0.55 dst=10.99.0.2 sport=5000 dport=5000 src=10.99.0.2 dst=10.20.0.55 sport=5000 dport=5000 mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=10.20.0.56 dst=203.0.113.2 sport=50004 dport=443 src=203.0.113.2 dst=10.20.0.56 sport=443 dport=50004 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=198.51.100.9 dst=203.0.113.2 sport=50005 dport=443 src=10.20.0.10 dst=198.51.100.9 sport=443 dport=50005 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=10.20.0.57 dst=203.0.113.2 sport=50006 dport=443 src=10.20.0.10 dst=10.20.0.57 sport=443 dport=50006 [ASSURED] mark=0 use=1
ipv6     10 udp      17 29 src=fd00::5 dst=2001:db8::1 sport=1 dport=2 src=2001:db8::1 dst=fd00::5 sport=2 dport=1 mark=0 use=1
ipv4     2 gre      47 179 src=10.20.0.58 dst=192.0.2.9 srckey=0x0 dstkey=0x0 src=192.0.2.9 dst=10.20.0.58 srckey=0x0 dstkey=0x0 mark=0 use=1
conntrack v1.4.9 (conntrack-tools): 12 flow entries have been shown.
`

var scope = Scope{Wan: "wan0", Nets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/24")}}

// routes is the kernel's answer per destination, as `ip -j route get` prints it.
var routes = map[string]string{
	"198.51.100.7": `[{"dst":"198.51.100.7","gateway":"203.0.113.1","dev":"wan0","prefsrc":"203.0.113.2","flags":[],"uid":0,"cache":[]}]`,
	"192.0.2.80":   `[{"dst":"192.0.2.80","gateway":"203.0.113.1","dev":"wan0","prefsrc":"203.0.113.2","flags":[],"uid":0,"cache":[]}]`,
	"192.0.2.1":    `[{"dst":"192.0.2.1","gateway":"203.0.113.1","dev":"wan0","prefsrc":"203.0.113.2","flags":[],"uid":0,"cache":[]}]`,
	"192.0.2.9":    `[{"dst":"192.0.2.9","gateway":"203.0.113.1","dev":"wan0","prefsrc":"203.0.113.2","flags":[],"uid":0,"cache":[]}]`,
	"10.99.0.2":    `[{"dst":"10.99.0.2","dev":"wg0","prefsrc":"10.99.0.1","flags":[],"uid":0,"cache":[]}]`,
	"203.0.113.2":  `[{"type":"local","dst":"203.0.113.2","dev":"lo","prefsrc":"203.0.113.2","flags":[],"uid":0,"cache":["local"]}]`,
}

type fake struct {
	calls   [][]string
	routes  map[string]string
	table   string
	failDel map[string]string // flow src -> stderr of a failed delete
}

func (f *fake) exec(_ context.Context, argv ...string) (string, error) {
	f.calls = append(f.calls, argv)
	switch {
	case argv[0] == "conntrack" && argv[1] == "-L":
		return f.table, nil
	case argv[0] == "ip":
		if out, ok := f.routes[argv[len(argv)-1]]; ok {
			return out, nil
		}
		return "", errors.New("RTNETLINK answers: Network is unreachable")
	case argv[0] == "conntrack" && argv[1] == "-D":
		src := argv[slices.Index(argv, "-s")+1]
		if msg, ok := f.failDel[src]; ok {
			return "", errors.New(msg)
		}
		return "", nil
	}
	return "", nil
}

func (f *fake) deletes() []string {
	var out []string
	for _, c := range f.calls {
		if c[0] == "conntrack" && c[1] == "-D" {
			out = append(out, strings.Join(c, " "))
		}
	}
	return out
}

// R-NAT-9. TestSelect_RNAT9_OnlyUnNATedEntriesThatLeaveTheWAN: of a table with every kind of entry, the heal selects exactly the entries from a translated
// network, to a destination outside them that the kernel routes out of the WAN, whose reply goes back to the original source (no SNAT) from the original
// destination (no DNAT): the un-NATed WireGuard flow, a TCP flow of the second zone, an ICMP echo and a GRE flow. Never a NATed flow, a flow between zones, a
// flow to a VPN peer (routed on purpose), a flow to the box's own WAN address, a port forward or a hairpin, or IPv6.
func TestSelect_RNAT9_OnlyUnNATedEntriesThatLeaveTheWAN(t *testing.T) {
	f := &fake{routes: routes, table: table}
	r, err := Find(context.Background(), f.exec, scope)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range r.Found {
		got = append(got, x.String())
	}
	want := []string{"udp 10.20.0.50:51820 -> 198.51.100.7:51820", "tcp 10.30.0.9:50001 -> 192.0.2.80:443", "icmp 10.20.0.53 -> 192.0.2.1", "gre 10.20.0.58 -> 192.0.2.9"}
	if !slices.Equal(got, want) {
		t.Errorf("selected %q\nwant     %q", got, want)
	}
	if !r.Found[0].Unreplied || r.Found[1].Unreplied {
		t.Errorf("UNREPLIED: %+v", r.Found[:2])
	}
	if len(f.deletes()) != 0 {
		t.Errorf("Find deleted: %v", f.deletes())
	}
	// one route lookup per distinct destination that passed the address rules
	n := 0
	for _, c := range f.calls {
		if c[0] == "ip" {
			n++
		}
	}
	if n != 6 { // 198.51.100.7, 192.0.2.80, 192.0.2.1, 10.99.0.2, 203.0.113.2, 192.0.2.9
		t.Errorf("%d route lookups", n)
	}
}

// R-NAT-9. TestSelect_RNAT9_StandbyWithoutAWANDeletesNothing: on a shared-WAN standby the WAN device does not exist and every flow is routed to the active
// node over the LAN (R-SW-35): its un-NATed entries are right there (the active node translates them) and nothing is selected.
func TestSelect_RNAT9_StandbyWithoutAWANDeletesNothing(t *testing.T) {
	standby := map[string]string{}
	for k := range routes {
		standby[k] = `[{"dst":"` + k + `","gateway":"10.20.0.2","dev":"lan0","prefsrc":"10.20.0.3","flags":[],"uid":0,"cache":[]}]`
	}
	f := &fake{routes: standby, table: table}
	r, err := Heal(context.Background(), f.exec, scope, "test")
	if err != nil || len(r.Found) != 0 || len(f.deletes()) != 0 {
		t.Errorf("standby: %+v %v deletes %v", r, err, f.deletes())
	}
	for _, c := range f.calls {
		if c[0] == "logger" {
			t.Errorf("nothing found, yet a journal line: %v", c)
		}
	}
}

// R-NAT-9. TestHeal_RNAT9_DeletesByTupleOnlyWithoutSNAT: each selected entry is deleted by its original tuple and `-q <its source>` (the kernel matches
// only an entry whose reply still goes to the private source, so a NATed replacement is never deleted); a protocol without ports is matched on its addresses;
// "0 flow entries" (it expired or was replaced in the meantime) is not a failure; another error is reported; one journal line (tag dmz-nat) says why, how
// many and which.
func TestHeal_RNAT9_DeletesByTupleOnlyWithoutSNAT(t *testing.T) {
	f := &fake{routes: routes, table: table, failDel: map[string]string{
		"10.20.0.53": "conntrack v1.4.9 (conntrack-tools): 0 flow entries have been deleted.",
		"10.20.0.58": "conntrack v1.4.9 (conntrack-tools): Operation not permitted",
	}}
	r, err := Heal(context.Background(), f.exec, scope, "VRRP MASTER")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"conntrack -D -p udp -s 10.20.0.50 -d 198.51.100.7 -q 10.20.0.50 --sport 51820 --dport 51820",
		"conntrack -D -p tcp -s 10.30.0.9 -d 192.0.2.80 -q 10.30.0.9 --sport 50001 --dport 443",
		"conntrack -D -s 10.20.0.53 -d 192.0.2.1 -q 10.20.0.53",
		"conntrack -D -s 10.20.0.58 -d 192.0.2.9 -q 10.20.0.58",
	}
	if got := f.deletes(); !slices.Equal(got, want) {
		t.Errorf("deletes\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r.Deleted != 2 || len(r.Failed) != 1 || !strings.Contains(r.Failed[0], "gre 10.20.0.58 -> 192.0.2.9: ") {
		t.Errorf("report: %+v", r)
	}
	var logs []string
	for _, c := range f.calls {
		if c[0] == "logger" {
			logs = append(logs, strings.Join(c, " "))
		}
	}
	if len(logs) != 1 || !strings.HasPrefix(logs[0], "logger -t dmz-nat nat-heal (VRRP MASTER): 4 conntrack entries left the WAN with a LAN source and no NAT") ||
		!strings.Contains(logs[0], "deleted 2: udp 10.20.0.50:51820 -> 198.51.100.7:51820, ") || !strings.Contains(logs[0], "1 deletes failed") {
		t.Errorf("journal: %q", logs)
	}
}

// R-NAT-9. TestHeal_RNAT9_Bounded: a run deletes at most MaxDelete entries and names at most MaxNamed; the rest waits for the next run.
func TestHeal_RNAT9_Bounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxDelete+10; i++ {
		b.WriteString("ipv4     2 udp      17 29 src=10.20.0.50 dst=198.51.100.7 sport=" + itoa(10000+i) + " dport=9 [UNREPLIED] src=198.51.100.7 dst=10.20.0.50 sport=9 dport=" + itoa(10000+i) + " mark=0 use=1\n")
	}
	f := &fake{routes: routes, table: b.String()}
	r, err := Heal(context.Background(), f.exec, scope, "test")
	if err != nil || r.Deleted != MaxDelete || !r.Truncated || len(f.deletes()) != MaxDelete {
		t.Errorf("deleted %d truncated %v err %v", r.Deleted, r.Truncated, err)
	}
	if !strings.HasSuffix(r.Names(), "and 261 more") || !strings.Contains(r.Summary(), "more remain for the next run") {
		t.Errorf("%s / %s", r.Names(), r.Summary())
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// R-NAT-9. TestHeal_RNAT9_UnreadableTable: a table that cannot be read is an error and a journal line, never a delete.
func TestHeal_RNAT9_UnreadableTable(t *testing.T) {
	calls := 0
	run := func(_ context.Context, argv ...string) (string, error) {
		calls++
		if argv[0] == "conntrack" {
			return "", errors.New("Operation not permitted")
		}
		if argv[0] != "logger" {
			t.Errorf("ran %v", argv)
		}
		return "", nil
	}
	if _, err := Heal(context.Background(), run, scope, "test"); err == nil || calls != 2 {
		t.Errorf("err %v calls %d", err, calls)
	}
}

// R-NAT-9. TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises: the daemon heals at its first look, when the nat_leak counter rose, and not more often than
// MinInterval (a rise inside the interval is healed at the first look after it); a counter that stays put or cannot be read asks for nothing.
func TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var w Watch
	steps := []struct {
		at    time.Duration
		count float64
		ok    bool
		want  bool
	}{
		{0, 3, true, true}, // the first look: a counter from before the start
		{5 * time.Second, 3, true, false},
		{20 * time.Second, 3, true, false},
		{25 * time.Second, 4, true, true},  // rose
		{28 * time.Second, 9, true, false}, // rose again inside the interval: waits
		{30 * time.Second, 9, false, false},
		{36 * time.Second, 9, true, true},  // the interval is over: the pending rise is healed
		{50 * time.Second, 0, true, false}, // the ruleset was reloaded, the counter restarts: no rise
		{70 * time.Second, 1, true, true},
	}
	for i, s := range steps {
		if got := w.Due(t0.Add(s.at), s.count, s.ok); got != s.want {
			t.Errorf("step %d (%v, %v): due %v, want %v", i, s.at, s.count, got, s.want)
		}
	}
}

// R-NAT-9. TestRouteDev_RNAT9: the device of `ip -j route get`; none for an unparsable or empty answer.
func TestRouteDev_RNAT9(t *testing.T) {
	for in, want := range map[string]string{routes["198.51.100.7"]: "wan0", routes["203.0.113.2"]: "lo", "": "", "[]": "", "garbage": ""} {
		if got := RouteDev(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// R-NAT-9: an entry to a multicast, broadcast or link-local destination is never a candidate: the box's own IGMP report from its LAN address to 224.0.0.22
// matched every rule below the destination (found by the bed's V5.off, 2.0.47), and the default route answers `ip route get` for it.
func TestCandidates_RNAT9_NeverMulticastBroadcastOrLinkLocal(t *testing.T) {
	line := func(dst string) string {
		return "ipv4     2 unknown  2 598 src=10.20.0.1 dst=" + dst + " [UNREPLIED] src=" + dst + " dst=10.20.0.1 mark=0 use=1\n"
	}
	tests := []struct {
		dst  string
		want int
	}{
		{"224.0.0.22", 0}, {"239.255.255.250", 0}, {"255.255.255.255", 0}, {"169.254.1.1", 0},
		{"198.51.100.7", 1}, // an ordinary destination is still a candidate
	}
	for _, tc := range tests {
		t.Run(tc.dst, func(t *testing.T) {
			if got := Candidates(line(tc.dst), scope); len(got) != tc.want {
				t.Errorf("%s: %d candidates, want %d: %v", tc.dst, len(got), tc.want, got)
			}
		})
	}
}

// report-99: a flow to a network the configuration routes through a VPN tunnel (a site peer's prefixes, a peer's address) is without NAT on purpose; at a
// ruleset load or a takeover the tunnel route may not be back yet and `ip route get` names the WAN, so the selection excludes those networks by
// configuration, not by the momentary route.
func TestCandidates_RNAT9_NeverAConfiguredTunnelNetwork(t *testing.T) {
	s := Scope{Wan: "wan0", Nets: []netip.Prefix{netip.MustParsePrefix("10.50.17.0/24")}, Routed: []netip.Prefix{netip.MustParsePrefix("10.200.17.0/24"), netip.MustParsePrefix("10.99.0.2/32")}}
	line := func(dst string) string {
		return "ipv4     2 udp      17 29 src=10.50.17.21 dst=" + dst + " sport=34871 dport=2112 src=" + dst + " dst=10.50.17.21 sport=2112 dport=34871 mark=0 use=1\n"
	}
	for _, tc := range []struct {
		dst  string
		want int
	}{
		{"10.200.17.21", 0}, {"10.99.0.2", 0}, // behind a site peer, a peer's own address
		{"10.100.17.21", 1}, {"198.51.100.7", 1}, // not configured: still judged by the route
	} {
		t.Run(tc.dst, func(t *testing.T) {
			if got := Candidates(line(tc.dst), s); len(got) != tc.want {
				t.Errorf("%s: %d candidates, want %d", tc.dst, len(got), tc.want)
			}
		})
	}
}

// report-99: ScopeOf carries every configured tunnel peer's networks (gateway-ha-vpn: a site peer with remote_prefixes 192.168.50.0/24).
func TestScopeOf_RNAT9_RoutedHoldsTheTunnelPeersNetworks(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := ScopeOf(m)
	if !ok {
		t.Fatal("the example has a lan -> wan NAT rule")
	}
	if !s.routed(netip.MustParseAddr("192.168.50.7")) {
		t.Errorf("192.168.50.0/24 (a site peer's remote prefix) is not in Routed: %v", s.Routed)
	}
	if s.routed(netip.MustParseAddr("198.51.100.7")) {
		t.Errorf("an internet address is in Routed: %v", s.Routed)
	}
}

// TestHeal_RNAT9_LogsWhereTheTimeWent is the Q-HA-47 measurement: the journal line of a heal that found something ends with the split of the run (the
// caller's load, the dump and its size, the route lookups and their count, the deletes); LogTiming writes the line for a run that found nothing.
func TestHeal_RNAT9_LogsWhereTheTimeWent(t *testing.T) {
	s := Scope{Nets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, Wan: "wan0"}
	table := "ipv4     2 udp      17 29 src=10.20.0.150 dst=203.0.113.1 sport=51820 dport=9200 src=203.0.113.1 dst=10.20.0.150 sport=9200 dport=51820 mark=0 use=1\n"
	var logs []string
	run := func(_ context.Context, argv ...string) (string, error) {
		switch argv[0] {
		case "conntrack":
			if argv[1] == "-L" {
				return table, nil
			}
			return "", nil
		case "ip":
			return `[{"dst":"203.0.113.1","dev":"wan0"}]`, nil
		case "logger":
			logs = append(logs, strings.Join(argv[3:], " "))
		}
		return "", nil
	}
	if _, err := HealTimed(context.Background(), run, s, "VRRP MASTER", 7*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "(load 7 ms, dump ") || !strings.Contains(logs[0], "for 1 entries, routes ") || !strings.Contains(logs[0], "for 1 destinations, delete ") {
		t.Errorf("the heal's line: %q", logs)
	}
	logs = nil
	r, err := HealTimed(context.Background(), func(_ context.Context, argv ...string) (string, error) {
		if argv[0] == "logger" {
			logs = append(logs, strings.Join(argv[3:], " "))
		}
		return "", nil
	}, s, "VRRP MASTER", 0, nil)
	if err != nil || len(logs) != 0 {
		t.Fatalf("a run that found nothing logged by itself: %v %q", err, logs)
	}
	LogTiming(context.Background(), func(_ context.Context, argv ...string) (string, error) {
		logs = append(logs, strings.Join(argv[3:], " "))
		return "", nil
	}, r, nil)
	if len(logs) != 1 || !strings.Contains(logs[0], "no conntrack entry leaves the WAN without NAT (load 0 ms") {
		t.Errorf("LogTiming: %q", logs)
	}
}

// TestHeal_RHA56_TakeoverLineNeverRunsLogger is report-129: with a log function (dmzctl's --why, the takeover's heal) every line goes to it and
// logger(1), which blocks once journald stops reading, is never started.
func TestHeal_RHA56_TakeoverLineNeverRunsLogger(t *testing.T) {
	s := Scope{Nets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, Wan: "wan0"}
	table := "ipv4     2 udp      17 29 src=10.20.0.150 dst=203.0.113.1 sport=51820 dport=9200 src=203.0.113.1 dst=10.20.0.150 sport=9200 dport=51820 mark=0 use=1\n"
	for _, c := range []struct {
		name  string
		table string
		err   error
	}{{"found one", table, nil}, {"found none", "", nil}, {"table unreadable", "", errors.New("conntrack: operation not permitted")}} {
		var got []string
		var argv0 []string
		run := func(_ context.Context, argv ...string) (string, error) {
			argv0 = append(argv0, argv[0])
			switch argv[0] {
			case "conntrack":
				if argv[1] == "-L" {
					return c.table, c.err
				}
			case "ip":
				return `[{"dst":"203.0.113.1","dev":"wan0"}]`, nil
			}
			return "", nil
		}
		logf := func(l string) { got = append(got, l) }
		if r, err := HealTimed(context.Background(), run, s, "VRRP MASTER", 0, logf); err == nil { // as dmzctl: LogTiming after a heal that ran
			LogTiming(context.Background(), run, r, logf)
		}
		if slices.Contains(argv0, "logger") {
			t.Errorf("%s: logger was started: %v", c.name, argv0)
		}
		if len(got) != 1 || !strings.Contains(got[0], "nat-heal (VRRP MASTER)") {
			t.Errorf("%s: lines %q, want one nat-heal line", c.name, got)
		}
	}
}
