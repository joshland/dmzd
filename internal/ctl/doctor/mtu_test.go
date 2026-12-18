// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// fakeNet is an injected command runner: `ip -j -d link show` answers from links, `ping` answers from pathMTU (the largest DF packet that reaches an
// address; an address missing from the map is silent), `nft list ruleset` from ruleset. No real network and no root.
type fakeNet struct {
	mu      sync.Mutex
	links   map[string]string // netns ("" = host) -> the JSON of `ip -j -d link show`
	pathMTU map[string]int    // target address -> the largest IP packet it takes
	ruleset string
	nftFail bool
	neigh   map[string]string // dev -> `ip -4 neigh show dev` output
	route   string
	noPing  bool
	pings   []string
	sizes   map[string][]int
	lose    int  // every lose-th probe that would be answered gets no reply (a loaded path, rig runs 808 and 809)
	silent  bool // a probe above the path MTU gets no reply instead of "message too long" (ICMP "too big" filtered on the way)
	sent    int
	local   map[string]string // target address -> the stderr of ping's exit status 2 (a local error: nothing was sent)
}

var pingSize = regexp.MustCompile(`-s (\d+)`)

func (f *fakeNet) Run(_ context.Context, c apply.Cmd) apply.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(c.Argv, " ")
	switch {
	case strings.HasPrefix(line, "ip -j -d link show"):
		return apply.Result{Stdout: f.links[""]}
	case strings.HasPrefix(line, "ip -n "):
		ns := c.Argv[2]
		if j, ok := f.links[ns]; ok {
			return apply.Result{Stdout: j}
		}
		return apply.Result{Code: 1, Stderr: "Cannot open network namespace"}
	case strings.HasPrefix(line, "nft list ruleset"):
		if f.nftFail {
			return apply.Result{Code: 1, Stderr: "Operation not permitted"}
		}
		return apply.Result{Stdout: f.ruleset}
	case strings.HasPrefix(line, "ip -4 neigh show dev "):
		return apply.Result{Stdout: f.neigh[c.Argv[5]]}
	case strings.HasPrefix(line, "ip -4 route show default"):
		return apply.Result{Stdout: f.route}
	}
	i := 0
	for i < len(c.Argv) && c.Argv[i] != "ping" {
		i++
	}
	if i == len(c.Argv) {
		return apply.Result{Code: 127, Err: fmt.Errorf("unexpected command %q", line)}
	}
	if f.noPing {
		return apply.Result{Code: 127, Err: fmt.Errorf("ping: command not found")}
	}
	f.pings = append(f.pings, line)
	addr := c.Argv[len(c.Argv)-1]
	hdr := 28
	if strings.Contains(line, " -6 ") {
		hdr = 48
	}
	if !strings.Contains(line, "-M do") {
		return apply.Result{Code: 2, Err: fmt.Errorf("a probe without -M do: %s", line)}
	}
	if e, ok := f.local[addr]; ok {
		return apply.Result{Code: 2, Stderr: e}
	}
	sm := pingSize.FindStringSubmatch(line)
	if sm == nil { // iputils refuses a negative size before sending: report-82
		return apply.Result{Code: 2, Stderr: "ping: invalid argument: '" + strings.Fields(line[strings.Index(line, "-s ")+3:])[0] + "'"}
	}
	size, _ := strconv.Atoi(sm[1])
	size += hdr
	if f.sizes == nil {
		f.sizes = map[string][]int{}
	}
	f.sizes[addr] = append(f.sizes[addr], size)
	max, ok := f.pathMTU[addr]
	lost := apply.Result{Code: 1, Stdout: "1 packets transmitted, 0 received, 100% packet loss"}
	switch {
	case !ok:
		return lost
	case size > max && f.silent:
		return lost
	case size > max:
		return apply.Result{Code: 1, Stderr: fmt.Sprintf("ping: local error: message too long, mtu=%d", max)}
	}
	if f.sent++; f.lose > 0 && f.sent%f.lose == 0 {
		return lost
	}
	return apply.Result{Stdout: "1 packets transmitted, 1 received"}
}

func linkJSON(rows ...string) string { return "[" + strings.Join(rows, ",") + "]" }

func nic(name string, mtu int) string {
	return fmt.Sprintf(`{"ifname":%q,"mtu":%d,"linkinfo":{}}`, name, mtu)
}

func kindLink(name string, mtu int, kind, parent string) string {
	return fmt.Sprintf(`{"ifname":%q,"mtu":%d,"link":%q,"linkinfo":{"info_kind":%q}}`, name, mtu, parent, kind)
}

func ip(s string) *netip.Addr { a := netip.MustParseAddr(s); return &a }

// baseModel is a standalone box: a WAN, one LAN zone, no HA, no tunnels, no IPv6.
func baseModel() *model.Model {
	return &model.Model{
		Wan:  &model.Wan{Link: model.Link{Name: "wan0"}, Gateway: ip("192.0.2.1")},
		Lans: []*model.Lan{{Link: model.Link{Name: "lan0"}, Zone: "lan0"}},
	}
}

func findF(fs []Finding, check string) *Finding {
	for i := range fs {
		if fs[i].Check == check {
			return &fs[i]
		}
	}
	return nil
}

func wantFinding(t *testing.T, fs []Finding, check string, lvl Level, alert string) Finding {
	t.Helper()
	f := findF(fs, check)
	if f == nil {
		t.Fatalf("no finding %q in %v", check, fs)
	}
	if f.Level != lvl || f.Alert != alert {
		t.Errorf("%s: level %s alert %q, want %s %q (%s)", check, f.Level, f.Alert, lvl, alert, f.Text)
	}
	return *f
}

func TestParseLinks_RDOC1(t *testing.T) {
	got, err := parseLinks(linkJSON(nic("wan0", 1500), kindLink("lan0.10", 1500, "vlan", "lan0")))
	if err != nil {
		t.Fatal(err)
	}
	if got["wan0"].MTU != 1500 || got["lan0.10"].Kind != "vlan" || got["lan0.10"].Parent != "lan0" {
		t.Errorf("got %+v", got)
	}
	if _, err := parseLinks("not json"); err == nil {
		t.Error("want an error for invalid JSON")
	}
}

// TestDeclaredMTU_RDOC1: a declared link has its own mtu; a VLAN without one takes its parent's; anything else 1500.
func TestDeclaredMTU_RDOC1(t *testing.T) {
	m := &model.Model{Links: []model.NetLink{
		{Name: "eth0", Kind: "ethernet", MTU: i64(9000)},
		{Name: "eth0.20", Kind: "vlan", Parent: sp("eth0"), Vid: i64(20)},
		{Name: "eth1", Kind: "ethernet"},
		{Name: "eth1.30", Kind: "vlan", Parent: sp("eth1"), Vid: i64(30), MTU: i64(1400)},
	}}
	for _, tc := range []struct {
		name string
		want int
		ok   bool
	}{{"eth0", 9000, true}, {"eth0.20", 9000, true}, {"eth1", 1500, true}, {"eth1.30", 1400, true}, {"undeclared", 1500, false}} {
		got, ok := declaredMTU(m, tc.name, 0)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %d %v, want %d %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func i64(n int64) *int64  { return &n }
func sp(s string) *string { return &s }

// TestCheckLinkMTUs_RDOC1: the kernel's link MTU against the config: above is a defect (AL-NET-1), below a warning (AL-NET-6), equal is ok.
func TestCheckLinkMTUs_RDOC1(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model func() *model.Model
		host  string
		check string
		lvl   Level
		alert string
	}{
		{"the rig NIC at 9100 under a 1500 config", baseModel, linkJSON(nic("wan0", 1500), nic("lan0", 9100)), "mtu.link lan0", Defect, "AL-NET-1"},
		{"a zone interface at the default", baseModel, linkJSON(nic("wan0", 1500), nic("lan0", 1500)), "mtu.link lan0", OK, ""},
		{"a link below the config", baseModel, linkJSON(nic("wan0", 1400), nic("lan0", 1500)), "mtu.link wan0", Warn, "AL-NET-6"},
		{"a declared jumbo link that matches", func() *model.Model {
			m := baseModel()
			m.Links = []model.NetLink{{Name: "lan0", Kind: "ethernet", MTU: i64(9000)}}
			return m
		}, linkJSON(nic("wan0", 1500), nic("lan0", 9000)), "mtu.link lan0", OK, ""},
		{"a declared jumbo link the NIC does not have", func() *model.Model {
			m := baseModel()
			m.Links = []model.NetLink{{Name: "lan0", Kind: "ethernet", MTU: i64(9000)}}
			return m
		}, linkJSON(nic("wan0", 1500), nic("lan0", 1500)), "mtu.link lan0", Warn, "AL-NET-6"},
		{"a VLAN takes its parent's MTU", func() *model.Model {
			m := baseModel()
			m.Links = []model.NetLink{{Name: "eth0", Kind: "ethernet", MTU: i64(9000)}, {Name: "lan0", Kind: "vlan", Parent: sp("eth0"), Vid: i64(10)}}
			return m
		}, linkJSON(nic("wan0", 1500), nic("eth0", 9000), kindLink("lan0", 1500, "vlan", "eth0")), "mtu.link lan0", Warn, "AL-NET-6"},
		{"a VLAN set above its parent by hand", baseModel, linkJSON(nic("wan0", 1500), nic("lan0", 1500), kindLink("lan0.5", 1600, "vlan", "lan0")), "mtu.link lan0.5", Defect, "AL-NET-1"},
		{"the HA link at 9100", func() *model.Model {
			m := baseModel()
			m.Ha = &model.Ha{Link: model.Link{Name: "ha0"}}
			return m
		}, linkJSON(nic("wan0", 1500), nic("lan0", 1500), nic("ha0", 9100)), "mtu.link ha0", Defect, "AL-NET-1"},
		{"a link that is absent is not an MTU fault", baseModel, linkJSON(nic("wan0", 1500)), "mtu.link lan0", OK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{links: map[string]string{"": tc.host}}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn}, tc.model())
			wantFinding(t, fs, tc.check, tc.lvl, tc.alert)
			if len(fn.pings) != 0 {
				t.Errorf("Probe is false but %d pings were sent", len(fn.pings))
			}
		})
	}
}

// TestCheckLinkMTUs_RDOC1_DeclaredLinkAboveIsNotAskedToDeclare: report-138, Q-LINK-4 C. A declared link whose NIC is above its mtu is still AL-NET-1,
// but the remedy names the apply, not a declaration that is already there; an undeclared one keeps "declare it under `links:`".
func TestCheckLinkMTUs_RDOC1_DeclaredLinkAboveIsNotAskedToDeclare(t *testing.T) {
	m := baseModel()
	m.Links = []model.NetLink{{Name: "wan0", Kind: "ethernet", MTU: i64(1500)}}
	fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: &fakeNet{links: map[string]string{"": linkJSON(nic("wan0", 9100), nic("lan0", 9100))}}}, m)
	for _, f := range fs {
		switch f.Check {
		case "mtu.link wan0":
			if f.Alert != "AL-NET-1" || strings.Contains(f.Text, "declare it under") || !strings.Contains(f.Text, "dmzctl apply") {
				t.Errorf("declared wan0: %s %s", f.Alert, f.Text)
			}
		case "mtu.link lan0":
			if f.Alert != "AL-NET-1" || !strings.Contains(f.Text, "declare it under `links:` (mtu: 1500)") {
				t.Errorf("undeclared lan0: %s %s", f.Alert, f.Text)
			}
		}
	}
}

// TestCheckLinkMTUs_RDOC1_Tunnels: WireGuard must fit its underlay (60 bytes over IPv4, 80 over IPv6), 6in4 has the configured MTU (default 1480), and the
// overlays are bounded by their underlay.
func TestCheckLinkMTUs_RDOC1_Tunnels(t *testing.T) {
	wg := func(v6 bool) *model.Model {
		m := baseModel()
		if v6 {
			m.Wan.IPv6 = &model.WanV6{Mode: "slaac"}
		}
		m.Namespaces = []*model.Namespace{{Name: "remote", Tunnels: []*model.Tunnel{{Name: "s2s-a"}}}}
		return m
	}
	sixin4 := func(mtu int64) *model.Model {
		m := baseModel()
		m.Wan.IPv6 = &model.WanV6{Mode: "tunnel", Tunnel: &model.Tunnel6{Type: "he", MTU: mtu, Server6: netip.MustParseAddr("2001:db8::1")}}
		return m
	}
	admin := func() *model.Model {
		m := baseModel()
		m.Admin = &model.Admin{Paths: []model.AdminPath{{Name: "lan", Iface: "wgadm-lan", Underlay: "lan0", Endpoint: ip("10.0.0.2")}}}
		return m
	}
	haov := func() *model.Model {
		m := baseModel()
		m.Ha = &model.Ha{Link: model.Link{Name: "ha0"}, Overlay: &model.LinkOverlay{Iface: "wgha", Underlay: "ha0"}}
		return m
	}
	std := func(extra ...string) string {
		return linkJSON(append([]string{nic("wan0", 1500), nic("lan0", 1500), nic("ha0", 1500)}, extra...)...)
	}
	for _, tc := range []struct {
		name  string
		m     *model.Model
		host  string
		ns    map[string]string
		check string
		lvl   Level
		alert string
	}{
		{"WireGuard at its default 1420 over IPv4", wg(false), std(), map[string]string{"remote": linkJSON(nic("s2s-a", 1420))}, "mtu.link s2s-a", OK, ""},
		{"WireGuard at 1500: no room for the 60 bytes", wg(false), std(), map[string]string{"remote": linkJSON(nic("s2s-a", 1500))}, "mtu.link s2s-a", Defect, "AL-NET-1"},
		{"WireGuard at 1440 over IPv4 is the limit", wg(false), std(), map[string]string{"remote": linkJSON(nic("s2s-a", 1440))}, "mtu.link s2s-a", OK, ""},
		{"WireGuard at 1440 where the WAN has IPv6 (80 bytes)", wg(true), std(), map[string]string{"remote": linkJSON(nic("s2s-a", 1440))}, "mtu.link s2s-a", Defect, "AL-NET-1"},
		{"WireGuard at 1420 where the WAN has IPv6", wg(true), std(), map[string]string{"remote": linkJSON(nic("s2s-a", 1420))}, "mtu.link s2s-a", OK, ""},
		{"6in4 at the default 1480", sixin4(1480), std(nic("he-wan0", 1480)), nil, "mtu.link he-wan0", OK, ""},
		{"6in4 at 1500 against a config of 1480", sixin4(1480), std(nic("he-wan0", 1500)), nil, "mtu.link he-wan0", Defect, "AL-NET-1"},
		{"6in4 at 1280 against a config of 1480", sixin4(1480), std(nic("he-wan0", 1280)), nil, "mtu.link he-wan0", Warn, "AL-NET-6"},
		{"admin overlay at 1420 over a 1500 underlay", admin(), std(nic("wgadm-lan", 1420)), nil, "mtu.link wgadm-lan", OK, ""},
		{"admin overlay at 1500", admin(), std(nic("wgadm-lan", 1500)), nil, "mtu.link wgadm-lan", Defect, "AL-NET-1"},
		{"HA overlay at 1420 (80 bytes over link-local IPv6)", haov(), std(nic("wgha", 1420)), nil, "mtu.link wgha", OK, ""},
		{"HA overlay at 1440", haov(), std(nic("wgha", 1440)), nil, "mtu.link wgha", Defect, "AL-NET-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := map[string]string{"": tc.host}
			for k, v := range tc.ns {
				links[k] = v
			}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: &fakeNet{links: links}}, tc.m)
			wantFinding(t, fs, tc.check, tc.lvl, tc.alert)
		})
	}
}

// TestSweep_RDOC2: the DF sweep tries the link MTU first, then the floor, then bisects; the result is the largest packet that passed.
func TestSweep_RDOC2(t *testing.T) {
	for _, tc := range []struct {
		name        string
		addr        string
		pathMTU     int // 0: silent
		hi          int
		wantLargest int
		wantAnswer  bool
		maxProbes   int
	}{
		{"the whole link passes in one probe", "192.0.2.1", 1500, 1500, 1500, true, 1},
		{"a path of 1400 under a 1500 link", "192.0.2.1", 1400, 1500, 1400, true, 12},
		{"a path of 1492 (PPPoE)", "192.0.2.1", 1492, 1500, 1492, true, 12},
		{"a path at the IPv4 floor", "192.0.2.1", 576, 1500, 576, true, 12},
		{"a jumbo link, a path of 1500", "192.0.2.1", 1500, 9000, 1500, true, 15},
		{"IPv6 floor 1280", "2001:db8::1", 1280, 1500, 1280, true, 12},
		{"IPv6 path of 1480", "2001:db8::1", 1480, 1500, 1480, true, 12},
		{"no answer at all is not an MTU fault", "192.0.2.1", 0, 1500, 0, false, 6},
		{"a path below the floor answers nothing", "192.0.2.1", 500, 1500, 0, false, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{pathMTU: map[string]int{}}
			if tc.pathMTU > 0 {
				fn.pathMTU[tc.addr] = tc.pathMTU
			}
			e := &MTUEnv{Run: fn, Probe: true}
			r := e.sweep(context.Background(), target{Label: tc.addr, Addr: netip.MustParseAddr(tc.addr), Hi: tc.hi})
			if r.Largest != tc.wantLargest || r.Answered != tc.wantAnswer {
				t.Errorf("got largest %d answered %v, want %d %v", r.Largest, r.Answered, tc.wantLargest, tc.wantAnswer)
			}
			if r.Probes > tc.maxProbes {
				t.Errorf("%d probes, want at most %d", r.Probes, tc.maxProbes)
			}
		})
	}
}

// TestSweep_RDOC2_LostRepliesAreNotTooBig: R-DOC-2, rig runs 808 and 809. A size without any answer is tried three times before it counts as too big, so a
// loaded path that loses replies still measures its MTU (sa-a's 6in4 tunnel measured 1390, 1429 and 1463 under the failover and perf load, a false AL-NET-3);
// a path that drops oversized packets silently (no ICMP "too big") is still found.
func TestSweep_RDOC2_LostRepliesAreNotTooBig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lose    int
		silent  bool
		hi, mtu int
	}{
		{"every second reply lost, the tunnel passes", 2, false, 1480, 1480},
		{"every third reply lost, a path of 1452 under 1480", 3, false, 1480, 1452},
		{"oversized packets dropped silently", 0, true, 1500, 1400},
		{"silent drops and lost replies", 4, true, 1500, 1400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{pathMTU: map[string]int{"2001:db8::1": tc.mtu}, lose: tc.lose, silent: tc.silent}
			e := &MTUEnv{Run: fn, Probe: true}
			r := e.sweep(context.Background(), target{Label: "t", Addr: netip.MustParseAddr("2001:db8::1"), Hi: tc.hi})
			if r.Largest != tc.mtu || !r.Answered {
				t.Errorf("largest %d answered %v, want %d (sizes %v)", r.Largest, r.Answered, tc.mtu, fn.sizes["2001:db8::1"])
			}
		})
	}
}

// TestPing_RDOC2_Flags: IPv4 probes are `ping -M do -s`, IPv6 probes `ping -6 -M do -s`; the payload is the packet minus 28 (IPv4) or 48 (IPv6) bytes;
// a tunnel's far end is pinged from inside its namespace.
func TestPing_RDOC2_Flags(t *testing.T) {
	fn := &fakeNet{pathMTU: map[string]int{"192.0.2.1": 1500, "2001:db8::1": 1500, "172.31.0.2": 1420}}
	e := &MTUEnv{Run: fn, Probe: true}
	e.ping(context.Background(), target{Addr: netip.MustParseAddr("192.0.2.1")}, 1500)
	e.ping(context.Background(), target{Addr: netip.MustParseAddr("2001:db8::1")}, 1480)
	e.ping(context.Background(), target{Addr: netip.MustParseAddr("172.31.0.2"), Netns: "remote"}, 1420)
	want := []string{
		"ping -n -c 1 -W 1 -M do -s 1472 192.0.2.1",
		"ping -6 -n -c 1 -W 1 -M do -s 1432 2001:db8::1",
		"ip netns exec remote ping -n -c 1 -W 1 -M do -s 1392 172.31.0.2",
	}
	for i, w := range want {
		if i >= len(fn.pings) || fn.pings[i] != w {
			t.Errorf("ping %d: got %q, want %q", i, fn.pings, w)
		}
	}
}

// TestPing_RDOC2_NoPing: a host without ping is a warning, not a verdict on the MTU.
func TestPing_RDOC2_NoPing(t *testing.T) {
	fn := &fakeNet{noPing: true, links: map[string]string{"": linkJSON(nic("wan0", 1500), nic("lan0", 1500))}}
	fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true, Internet: true}, baseModel())
	f := wantFinding(t, fs, "mtu.path WAN gateway 192.0.2.1", Warn, "")
	if !strings.Contains(f.Text, "cannot run ping") {
		t.Errorf("text %q", f.Text)
	}
}

// TestOwnPaths_RDOC2: the sweeps to the box's own endpoints: the HA peer, tunnel far ends, overlay peers, the WAN gateway and LAN neighbours.
func TestOwnPaths_RDOC2(t *testing.T) {
	m := baseModel()
	m.Ha = &model.Ha{Link: model.Link{Name: "ha0"}, Peer: netip.MustParseAddr("10.9.9.2"),
		Overlay: &model.LinkOverlay{Iface: "wgha", Underlay: "ha0", Peer: netip.MustParseAddr("fd00::2")}}
	m.Admin = &model.Admin{Paths: []model.AdminPath{{Name: "lan", Iface: "wgadm-lan", Underlay: "lan0", Peer: netip.MustParseAddr("fd01::2"), Endpoint: ip("10.0.0.2")}}}
	m.Wan.IPv6 = &model.WanV6{Mode: "tunnel", Tunnel: &model.Tunnel6{MTU: 1480, Server6: netip.MustParseAddr("2001:db8::1")}}
	m.Namespaces = []*model.Namespace{{Name: "remote", Tunnels: []*model.Tunnel{{Name: "s2s-a", Peers: []*model.Peer{{Name: "site", IP: ip("172.31.0.2")}}}}}}
	host := linkJSON(nic("wan0", 1500), nic("lan0", 1500), nic("ha0", 1500), nic("wgha", 1420), nic("wgadm-lan", 1420), nic("he-wan0", 1480))
	for _, tc := range []struct {
		name    string
		pathMTU map[string]int
		check   string
		lvl     Level
		alert   string
	}{
		{"HA peer takes the full MTU", map[string]int{"10.9.9.2": 1500}, "mtu.path HA peer 10.9.9.2 over ha0", OK, ""},
		{"HA link squeezed by a switch to 1400", map[string]int{"10.9.9.2": 1400}, "mtu.path HA peer 10.9.9.2 over ha0", Defect, "AL-NET-2"},
		{"HA peer silent", map[string]int{}, "mtu.path HA peer 10.9.9.2 over ha0", Warn, ""},
		{"HA overlay peer", map[string]int{"fd00::2": 1420}, "mtu.path HA overlay peer fd00::2", OK, ""},
		{"admin overlay peer below its MTU", map[string]int{"fd01::2": 1300}, "mtu.path admin overlay peer fd01::2 over wgadm-lan", Defect, "AL-NET-2"},
		{"WAN gateway", map[string]int{"192.0.2.1": 1500}, "mtu.path WAN gateway 192.0.2.1", OK, ""},
		{"WAN gateway behind PPPoE", map[string]int{"192.0.2.1": 1492}, "mtu.path WAN gateway 192.0.2.1", Defect, "AL-NET-2"},
		{"6in4 far end at the tunnel MTU", map[string]int{"2001:db8::1": 1480}, "mtu.path 6in4 tunnel far end 2001:db8::1", OK, ""},
		{"tunnel peer", map[string]int{"172.31.0.2": 1420}, "mtu.path tunnel s2s-a peer site 172.31.0.2", OK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{links: map[string]string{"": host, "remote": linkJSON(nic("s2s-a", 1420))}, pathMTU: tc.pathMTU}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true}, m)
			wantFinding(t, fs, tc.check, tc.lvl, tc.alert)
			for addr := range fn.sizes {
				if strings.HasPrefix(addr, "8.8.8.8") || addr == "1.1.1.1" {
					t.Errorf("Internet is false but %s was probed", addr)
				}
			}
		})
	}
}

// TestOwnPaths_RDOC2_LanClients: a LAN client that answers only below the zone's MTU is a warning (AL-NET-7), never a defect; a client that is silent is "no answer".
func TestOwnPaths_RDOC2_LanClients(t *testing.T) {
	host := linkJSON(nic("wan0", 1500), nic("lan0", 1500))
	neigh := "10.1.0.5 lladdr aa:bb:cc:00:00:05 REACHABLE\n10.1.0.6 lladdr aa:bb:cc:00:00:06 STALE\n10.1.0.7 lladdr aa:bb:cc:00:00:07 FAILED\n10.1.0.8  FAILED\n"
	fn := &fakeNet{links: map[string]string{"": host}, neigh: map[string]string{"lan0": neigh}, pathMTU: map[string]int{"10.1.0.5": 1500, "10.1.0.6": 1280}}
	fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true}, baseModel())
	wantFinding(t, fs, "mtu.path LAN client 10.1.0.5 on lan0", OK, "")
	wantFinding(t, fs, "mtu.path LAN client 10.1.0.6 on lan0", Warn, "AL-NET-7")
	if findF(fs, "mtu.path LAN client 10.1.0.7 on lan0") != nil || findF(fs, "mtu.path LAN client 10.1.0.8 on lan0") != nil {
		t.Error("a FAILED neighbour must not be probed")
	}
}

// TestWanGateway_RDOC2: a DHCP WAN has no gateway key; the first hop is the default route's next hop.
func TestWanGateway_RDOC2(t *testing.T) {
	m := baseModel()
	m.Wan.Gateway = nil
	fn := &fakeNet{route: "default via 198.51.100.1 proto dhcp src 198.51.100.7 metric 1000\n"}
	got := wanGateway(context.Background(), &MTUEnv{Run: fn}, m)
	if got != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("got %v", got)
	}
	fn.route = ""
	if wanGateway(context.Background(), &MTUEnv{Run: fn}, m).IsValid() {
		t.Error("no default route: no gateway")
	}
}

// internetFixture is a dual-stack box on a 6in4 tunnel unless noTunnel.
func internetModel(tunnel bool, v6 bool, doctor *model.DoctorConf) *model.Model {
	m := baseModel()
	m.Wan.Gateway = nil
	m.Doctor = doctor
	if v6 && tunnel {
		m.Wan.IPv6 = &model.WanV6{Mode: "tunnel", Tunnel: &model.Tunnel6{Type: "he", MTU: 1480, Server6: netip.MustParseAddr("2001:db8::1")}}
	} else if v6 {
		m.Wan.IPv6 = &model.WanV6{Mode: "slaac"}
	}
	return m
}

// TestInternet_RDOC4: both families are probed with the built-in targets, only with Internet set; the IPv6 sweep over a 6in4 tunnel must equal the tunnel MTU.
func TestInternet_RDOC4(t *testing.T) {
	host := linkJSON(nic("wan0", 1500), nic("lan0", 1500), nic("he-wan0", 1480))
	allV4 := map[string]int{"8.8.8.8": 1500, "1.1.1.1": 1500}
	for _, tc := range []struct {
		name     string
		m        *model.Model
		pathMTU  map[string]int
		internet bool
		checks   map[string]struct {
			lvl   Level
			alert string
		}
		probed    []string
		notProbed []string
	}{
		{name: "IPv4 and the 6in4 tunnel at 1480: both families ok", m: internetModel(true, true, nil),
			pathMTU: map[string]int{"8.8.8.8": 1500, "1.1.1.1": 1500, "2001:4860:4860::8888": 1480, "2606:4700:4700::1111": 1480}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 8.8.8.8": {OK, ""}, "mtu.internet 1.1.1.1": {OK, ""}, "mtu.internet 2001:4860:4860::8888": {OK, ""}, "mtu.internet 2606:4700:4700::1111": {OK, ""}},
			probed: []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"}},
		{name: "6in4 tunnel whose path carries 1400: a tunnel configuration finding", m: internetModel(true, true, nil),
			pathMTU: map[string]int{"8.8.8.8": 1500, "2001:4860:4860::8888": 1400, "2606:4700:4700::1111": 1400}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 2001:4860:4860::8888": {Defect, "AL-NET-3"}, "mtu.internet 2606:4700:4700::1111": {Defect, "AL-NET-3"}}},
		{name: "IPv4 path below the WAN MTU (PPPoE) is a warning, not a defect", m: internetModel(false, false, nil),
			pathMTU: map[string]int{"8.8.8.8": 1492, "1.1.1.1": 1492}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 8.8.8.8": {Warn, "AL-NET-5"}}, notProbed: []string{"2001:4860:4860::8888"}},
		{name: "native IPv6 (no tunnel): the sweep runs against the WAN MTU", m: internetModel(false, true, nil),
			pathMTU: map[string]int{"8.8.8.8": 1500, "2001:4860:4860::8888": 1500}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 2001:4860:4860::8888": {OK, ""}}},
		{name: "nobody answers: no answer from the target, never an MTU fault", m: internetModel(true, true, nil),
			pathMTU: map[string]int{}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 8.8.8.8": {Warn, ""}, "mtu.internet 2001:4860:4860::8888": {Warn, ""}}},
		{name: "one target of a family answers: the silent one is not a finding", m: internetModel(false, false, nil),
			pathMTU: map[string]int{"8.8.8.8": 1500}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 8.8.8.8": {OK, ""}, "mtu.internet 1.1.1.1": {OK, ""}}},
		{name: "an empty doctor.mtu_target switches the probes off", m: internetModel(true, true, &model.DoctorConf{Set: true}),
			pathMTU: allV4, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet": {OK, ""}}, notProbed: []string{"8.8.8.8", "1.1.1.1"}},
		{name: "the owner's list of either family replaces the defaults", m: internetModel(true, true, &model.DoctorConf{Set: true, MTUTargets: []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2620:fe::fe")}}),
			pathMTU: map[string]int{"9.9.9.9": 1500, "2620:fe::fe": 1480}, internet: true,
			checks: map[string]struct {
				lvl   Level
				alert string
			}{"mtu.internet 9.9.9.9": {OK, ""}, "mtu.internet 2620:fe::fe": {OK, ""}}, notProbed: []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"}},
		{name: "never from the daemon: Internet false probes nothing outside", m: internetModel(true, true, nil),
			pathMTU: allV4, internet: false, notProbed: []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{links: map[string]string{"": host}, pathMTU: tc.pathMTU, route: "default via 192.0.2.1\n"}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true, Internet: tc.internet}, tc.m)
			for check, want := range tc.checks {
				wantFinding(t, fs, check, want.lvl, want.alert)
			}
			for _, a := range tc.probed {
				if len(fn.sizes[a]) == 0 {
					t.Errorf("%s was not probed", a)
				}
			}
			for _, a := range tc.notProbed {
				if len(fn.sizes[a]) != 0 {
					t.Errorf("%s was probed", a)
				}
			}
		})
	}
}

// TestInternet_RDOC4_NoAnswerText: the text says "no answer from the target" and names no MTU.
func TestInternet_RDOC4_NoAnswerText(t *testing.T) {
	fn := &fakeNet{links: map[string]string{"": linkJSON(nic("wan0", 1500), nic("lan0", 1500))}}
	fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true, Internet: true}, internetModel(false, false, nil))
	f := wantFinding(t, fs, "mtu.internet 8.8.8.8", Warn, "")
	if !strings.Contains(f.Text, "no answer from the target") {
		t.Errorf("text %q", f.Text)
	}
}

// TestInternet_RDOC4_StandbyOfASharedWAN is report-82: on a shared-WAN standby wan0 is absent by design, so mtu.internet is one OK line and no ping is
// sent (it was a sweep with `-s -28` and "no answer"); without a shared WAN an absent WAN link is a warning, still without a ping.
func TestInternet_RDOC4_StandbyOfASharedWAN(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
		lvl    Level
		want   string
	}{
		{"shared-WAN standby", true, OK, "this node stands by: the WAN wan0 is held by the peer; the internet path is checked on the active node"},
		{"WAN link missing", false, Warn, "the WAN link wan0 is not present"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := internetModel(false, true, nil)
			if tc.shared {
				m.Ha = &model.Ha{Link: model.Link{Name: "ha0"}, Shared: &model.SharedWan{}}
			}
			fn := &fakeNet{links: map[string]string{"": linkJSON(nic("lan0", 1500), nic("ha0", 1500))}, pathMTU: map[string]int{"8.8.8.8": 1500}}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn, Probe: true, Internet: true}, m)
			var internet []Finding
			for _, f := range fs {
				if strings.HasPrefix(f.Check, "mtu.internet") {
					internet = append(internet, f)
				}
			}
			if len(internet) != 1 || internet[0].Level != tc.lvl || !strings.Contains(internet[0].Text, tc.want) {
				t.Errorf("mtu.internet: %+v, want one %s line %q", internet, tc.lvl, tc.want)
			}
			for _, p := range fn.pings {
				if strings.Contains(p, "8.8.8.8") || strings.Contains(p, "2001:4860") || strings.Contains(p, "-s -") {
					t.Errorf("a ping was sent: %s", p)
				}
			}
		})
	}
}

// TestSweep_RDOC2_LocalErrorsAndTheSizeFloor is report-82: a sweep never runs with a size below the smallest packet, and a local error of ping (exit
// status 2: `connect: Network is unreachable`, an invalid argument) is reported as what it is, never as "no answer from the target".
func TestSweep_RDOC2_LocalErrorsAndTheSizeFloor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		t      target
		local  map[string]string
		want   string
		probes int
	}{
		{"an absent link reads as MTU 0", target{Label: "x", Addr: netip.MustParseAddr("8.8.8.8"), Hi: 0}, nil,
			"not probed: the egress MTU is 0, below the smallest ping packet of 28 bytes (is the link present?)", 0},
		{"no route on this node", target{Label: "x", Addr: netip.MustParseAddr("2001:4860:4860::8888"), Hi: 1500},
			map[string]string{"2001:4860:4860::8888": "ping: connect: Network is unreachable\n"},
			"ping failed on this node, nothing was sent: ping: connect: Network is unreachable (not silence from the target, not an MTU fault)", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{local: tc.local}
			r := (&MTUEnv{Run: fn}).sweep(context.Background(), tc.t)
			if r.Probes != tc.probes || r.Answered {
				t.Errorf("probes %d answered %v, want %d probes and no answer: %v", r.Probes, r.Answered, tc.probes, fn.pings)
			}
			f := sweepFinding("mtu.internet x", tc.t, r, false)
			if len(f) != 1 || f[0].Level != Warn || f[0].Text != tc.want || strings.Contains(f[0].Text, "no answer") {
				t.Errorf("finding %+v, want %q", f, tc.want)
			}
		})
	}
}

// TestClamp_RDOC5: unequal MTUs on a forwarding path need an MSS clamp; equal MTUs need none.
func TestClamp_RDOC5(t *testing.T) {
	clampAll := "table inet dmz_fw {\n chain fwd {\n  tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu\n }\n}\n"
	clampTun := "table inet dmz_fw {\n chain fwd {\n  oifname \"he-wan0\" meta l4proto tcp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu\n }\n}\n"
	clampOther := "table inet dmz_fw {\n chain fwd {\n  oifname \"s2s-a\" tcp option maxseg size set rt mtu\n }\n}\n"
	for _, tc := range []struct {
		name    string
		m       *model.Model
		host    string
		ruleset string
		nftFail bool
		check   string
		lvl     Level
		alert   string
	}{
		{"equal MTUs: no clamp needed", baseModel(), linkJSON(nic("wan0", 1500), nic("lan0", 1500)), "", false, "mtu.clamp", OK, ""},
		{"a 9000 LAN and a 1500 WAN with no clamp", baseModel(), linkJSON(nic("wan0", 1500), nic("lan0", 9000)), "table inet dmz_fw {}\n", false, "mtu.clamp lan0-wan0", Warn, "AL-NET-4"},
		{"a 9000 LAN and a 1500 WAN with a general clamp", baseModel(), linkJSON(nic("wan0", 1500), nic("lan0", 9000)), clampAll, false, "mtu.clamp lan0-wan0", OK, ""},
		{"a clamp on another interface does not cover the path", baseModel(), linkJSON(nic("wan0", 1500), nic("lan0", 9000)), clampOther, false, "mtu.clamp lan0-wan0", Warn, "AL-NET-4"},
		{"the 6in4 tunnel (1480) against a 1500 LAN, clamped on the tunnel", internetModel(true, true, nil), linkJSON(nic("wan0", 1500), nic("lan0", 1500), nic("he-wan0", 1480)), clampTun, false, "mtu.clamp lan0-he-wan0", OK, ""},
		{"the 6in4 tunnel (1480) against a 1500 LAN, no clamp", internetModel(true, true, nil), linkJSON(nic("wan0", 1500), nic("lan0", 1500), nic("he-wan0", 1480)), "", false, "mtu.clamp lan0-he-wan0", Warn, "AL-NET-4"},
		{"the ruleset cannot be read", baseModel(), linkJSON(nic("wan0", 1500), nic("lan0", 9000)), "", true, "mtu.clamp", Warn, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNet{links: map[string]string{"": tc.host}, ruleset: tc.ruleset, nftFail: tc.nftFail}
			fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn}, tc.m)
			wantFinding(t, fs, tc.check, tc.lvl, tc.alert)
		})
	}
}

// TestDiagnose_RDOC1_SkipsWithoutMTUEnv: the daemon's doctor report passes no MTUEnv and gets no MTU finding; a failing `ip` is one warning.
func TestDiagnose_RDOC1_SkipsWithoutMTUEnv(t *testing.T) {
	if fs := DiagnoseMTU(context.Background(), nil, baseModel()); len(fs) != 0 {
		t.Errorf("a nil MTUEnv gave %v", fs)
	}
	fn := &fakeNet{links: map[string]string{"": "not json"}}
	fs := DiagnoseMTU(context.Background(), &MTUEnv{Run: fn}, baseModel())
	wantFinding(t, fs, "mtu.link", Warn, "")
}
