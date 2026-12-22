// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestNetns_RFW59_ExportReplay is the replay of a *Sense ruleset (R-FW-59, Q-FW-21): the export is migrated, the migrated gateway.yml is rendered
// and loaded into a netns router wired to one host per interface, and probes are sent through it. Each probe's expected verdict comes from the
// evaluator in senseeval_test.go, which reads the export itself; the router's verdict is whether the packet got past dmzd's filter (a counter in a
// later chain of the same hook: a packet accepted by dmzd's chains reaches it, one dropped or rejected does not).
//
// Probes are made from the rules: for each migrated rule, a packet inside it and one just outside (the next port), on each interface it is on, and
// a few plain ones per interface. A probe whose path crosses a rule dmzd does not migrate (a schedule, a floating rule, a gateway) or that the
// evaluator cannot decide (a host name in an alias) is not judged; probes to the box on the ports *Sense opens by itself (anti-lockout, DNS,
// DHCP, NTP) neither.
//
// The committed export (testdata/replay-*.xml) is synthetic. Real exports in samples/ (git-ignored, field data) are replayed when present: the
// test then prints its findings and does not fail on them (DMZD_REPLAY_STRICT=1 makes them failures).
func TestNetns_RFW59_ExportReplay(t *testing.T) {
	files, _ := filepath.Glob("testdata/replay-*.xml")
	samples, _ := filepath.Glob("../../samples/*/*.xml")
	for _, f := range append(files, samples...) {
		strict := strings.HasPrefix(f, "testdata/") || os.Getenv("DMZD_REPLAY_STRICT") == "1"
		t.Run(filepath.Base(f), func(t *testing.T) { replay(t, f, strict) })
	}
}

type replayProbe struct {
	spacket
	why  string
	want string
	by   *srule
}

func replay(t *testing.T, file string, strict bool) {
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := loadSense(data)
	if err != nil {
		t.Fatal(err)
	}
	first, err := opnsense.Convert(data, opnsense.Options{Source: filepath.Base(file)})
	if err != nil {
		t.Skipf("the migrator refuses the export: %v", err)
	}
	macs := map[string]string{}
	for i, oi := range first.Overview.Interfaces {
		macs[oi.Dev] = fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256)
	}
	macs["ha0"] = "02:00:00:00:ff:ff"
	res, err := opnsense.Convert(data, opnsense.Options{Source: filepath.Base(file), MACs: macs})
	if err != nil {
		t.Fatal(err)
	}
	// what the replay cannot know about the new host: a MAC left as a placeholder, and a WAN address from DHCP (a test address then stands in, for
	// the lab and the evaluator alike)
	res.YAML = regexp.MustCompile(`FILL-IN-MAC-OF-\S+`).ReplaceAllStringFunc(res.YAML, func(string) string {
		macs["#"+strconv.Itoa(len(macs))] = ""
		return fmt.Sprintf("'02:00:00:01:%02x:%02x'", len(macs)/256, len(macs)%256)
	})
	if i := strings.Index(res.YAML, "\nwan:\n"); i >= 0 {
		if j := strings.Index(res.YAML[i:], "\n  address: dhcp\n"); j >= 0 && !regexp.MustCompile("\n[^ \n]").MatchString(res.YAML[i+1:i+j]) { // still inside the wan block
			res.YAML = res.YAML[:i+j] + "\n  address: 192.0.2.2/24\n  gateway: 192.0.2.1\n" + res.YAML[i+j+len("\n  address: dhcp\n"):]
			ev.ifaces["wan"] = netip.MustParsePrefix("192.0.2.2/24")
		}
	}
	doc, err := config.Parse([]byte(res.YAML))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		if strict {
			t.Fatalf("the migrated file does not validate: %v", errs)
		}
		t.Skipf("the migrated file does not validate (%d errors; first: %s): an HA export needs the pair's answers", len(errs), errs[0])
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != len(ev.rules) {
		msg := fmt.Sprintf("the migrator reports %d enabled filter rules, the evaluator reads %d: the two cannot be lined up", len(res.Rules), len(ev.rules))
		if strict {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	// the interfaces: *Sense key -> dmzd interface, address and network
	type side struct {
		key, dev string
		addr     netip.Prefix
		wan      bool
	}
	var sides []side
	for _, oi := range res.Overview.Interfaces {
		p, ok := ev.ifaces[oi.Key]
		if !ok {
			continue
		}
		switch {
		case oi.Key == "wan" && !m.Wan.DHCP && m.Wan.Addr != nil:
			sides = append(sides, side{oi.Key, m.Wan.Name, p, true})
		case oi.Zone != "":
			for _, l := range m.Lans {
				if (l.Zone == oi.Zone || l.Name == oi.Zone) && l.Addr != nil {
					sides = append(sides, side{oi.Key, l.Name, p, false})
				}
			}
		}
	}
	if len(sides) < 2 || m.Wan.Gateway == nil {
		t.Skipf("the replay needs a static WAN with a gateway and a zone; this export has %d usable interfaces", len(sides))
	}
	byKey := map[string]side{}
	for _, s := range sides {
		byKey[s.key] = s
	}

	// the probes
	var probes []replayProbe
	host := func(p netip.Prefix, n int) netip.Addr { // the n-th address of the network that is not the box's own
		a := p.Masked().Addr()
		for i := 0; i < n || a == p.Addr() || a == p.Masked().Addr(); i++ {
			a = a.Next()
			if a == p.Addr() {
				a = a.Next()
			}
		}
		return a
	}
	internet := netip.MustParseAddr("198.51.100.200")
	outside := netip.MustParseAddr("198.18.0.77")
	// sample picks an address for a rule side's network token on interface key: inside the token (or outside it when negated), and for a
	// source inside the interface's network (dmzd's anti-spoof drops foreign sources on a zone, R-RT-1, which *Sense's antispoof does not model)
	sample := func(e sendpoint, key string, source bool) (netip.Addr, bool) {
		s := byKey[key]
		var cands []netip.Addr
		if source && !s.wan {
			cands = []netip.Addr{host(s.addr, 40), host(s.addr, 5), host(s.addr, 10), host(s.addr, 6), host(s.addr, 20), host(s.addr, 11)}
		} else {
			cands = []netip.Addr{internet, outside, netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.200")}
			for _, o := range sides {
				if o.key != key {
					cands = append(cands, host(o.addr, 40), host(o.addr, 10), host(o.addr, 11), host(o.addr, 20), host(o.addr, 80), o.addr.Addr())
				}
			}
			if !source {
				cands = append(cands, s.addr.Addr())
			}
		}
		for _, tok := range ev.tokenAddrs(e.net) { // the token's own addresses first, when they fit
			if source && !s.wan && !s.addr.Masked().Contains(tok) {
				continue
			}
			cands = append([]netip.Addr{tok}, cands...)
		}
		for _, a := range cands {
			in, ok := ev.netContains(e.net, a, 0)
			if !ok {
				return netip.Addr{}, false
			}
			if in != e.not {
				return a, true
			}
		}
		return netip.Addr{}, false
	}
	add := func(key, why, proto string, src, dst netip.Addr, port int) {
		probes = append(probes, replayProbe{spacket: spacket{iface: key, src: src, dst: dst, proto: proto, port: port}, why: why})
	}
	for _, r := range ev.rules {
		if r.floating || r.family == "inet6" || r.src.port != "" {
			continue
		}
		var keys []string
		for _, i := range r.ifaces {
			if _, ok := byKey[i]; ok {
				keys = append(keys, i)
			}
			for _, mem := range ev.groups[i] {
				if _, ok := byKey[mem]; ok {
					keys = append(keys, mem)
				}
			}
		}
		for _, key := range keys {
			src, ok1 := sample(r.src, key, true)
			dst, ok2 := sample(r.dst, key, false)
			if !ok1 || !ok2 {
				continue
			}
			protos := []string{r.proto}
			switch r.proto {
			case "any", "":
				protos = []string{"tcp", "icmp"}
			case "tcp/udp":
				protos = []string{"tcp", "udp"}
			case "tcp", "udp", "icmp":
			default:
				continue
			}
			for _, pr := range protos {
				port := 0
				if pr != "icmp" {
					port = ev.firstPort(r.dst.port)
					if port == 0 {
						port = 8080
					}
				}
				add(key, fmt.Sprintf("inside rule %d", r.n), pr, src, dst, port)
				if pr != "icmp" && r.dst.port != "" {
					add(key, fmt.Sprintf("next to rule %d (the port after its first)", r.n), pr, src, dst, port+1)
				}
			}
		}
	}
	for _, s := range sides { // plain probes per interface: to the internet, to every other interface, to the box
		src := host(s.addr, 40)
		if s.wan {
			src = netip.MustParseAddr("198.51.100.50")
		}
		dsts := []netip.Addr{internet, s.addr.Addr()}
		for _, o := range sides {
			if o.key != s.key {
				dsts = append(dsts, host(o.addr, 40))
			}
		}
		for _, d := range dsts {
			add(s.key, "plain", "tcp", src, d, 8080)
			add(s.key, "plain", "udp", src, d, 5060)
			add(s.key, "plain", "icmp", src, d, 0)
		}
		add(s.key, "plain to the box", "tcp", src, s.addr.Addr(), 22) // ssh and DNS to the box: what the to-the-box presets open (Q-MIG-6)
		add(s.key, "plain to the box", "udp", src, s.addr.Addr(), 53)
	}

	// what *Sense decides, and which probes are judged
	// *Sense's own rules: the anti-lockout rule on the LAN (tcp 22, 80, 443) and DHCP on any interface
	antiLockout := map[int]bool{22: true, 80: true, 443: true}
	var judged []replayProbe
	skipped := map[string]int{}
	seen := map[string]bool{}
	for _, p := range probes {
		sig := fmt.Sprintf("%s %s %s %s %d", p.iface, p.proto, p.src, p.dst, p.port)
		if seen[sig] {
			continue
		}
		seen[sig] = true
		if ev.self(p.dst) && (p.iface == "lan" && p.proto == "tcp" && antiLockout[p.port] || p.proto == "udp" && p.port == 67) {
			skipped["to the box on a port *Sense opens by itself"]++
			continue
		}
		if p.src == p.dst || ev.self(p.src) {
			continue
		}
		if p.dst.IsMulticast() || p.dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) { // Linux forwards no multicast without a multicast router
			skipped["multicast or broadcast"]++
			continue
		}
		want, by, ok := ev.decide(p.spacket)
		if !ok {
			skipped["the evaluator cannot decide (a host name or an unknown token in "+by.String()+")"]++
			continue
		}
		unmigrated := ""
		for _, r := range ev.rules {
			direct, group := ev.on(r, p.iface)
			if !(direct || group || r.floating && len(r.ifaces) == 0) {
				continue
			}
			if mt, ok := ev.matches(r, p.spacket); ok && mt && (res.Rules[r.n].Fate == "not migrated" || res.Rules[r.n].Fate == "disabled") {
				unmigrated = fmt.Sprintf("rule %d %q: %s", r.n, r.descr, res.Rules[r.n].Why)
				break
			}
		}
		if unmigrated != "" {
			skipped["crosses a rule that is not migrated"]++
			continue
		}
		p.want, p.by = want, by
		judged = append(judged, p)
	}
	if len(judged) == 0 {
		t.Fatalf("no probe could be judged (skipped: %v)", skipped)
	}

	// the lab: the router with the migrated ruleset, one host per interface
	l := newLab(t)
	hosts := map[string]string{}
	for i, s := range sides {
		h := host(s.addr, 250)
		if s.wan {
			h = *m.Wan.Gateway
		}
		hosts[s.key] = l.wire(seg{name: fmt.Sprintf("s%d", i), rif: s.dev, raddr: s.addr.String(), addrs: []string{netip.PrefixFrom(h, s.addr.Bits()).String()}, via: s.addr.Addr().String()})
	}
	l.run("ip", "-n", l.router, "route", "add", "default", "via", m.Wan.Gateway.String())
	l.rejectAsDrop = !l.canReject() // the replay tells only "got through" from "did not"; a reject is a "did not" either way
	l.loadDoc(res.YAML, file+" (migrated)")

	// a counter per probe, in chains after dmzd's on the same hooks
	var nftText strings.Builder
	nftText.WriteString("table inet dmzprobe {\n")
	for _, hook := range []string{"forward", "input"} {
		fmt.Fprintf(&nftText, "  chain %s { type filter hook %s priority 100; policy accept;\n", hook, hook)
		for i, p := range judged {
			match := "meta l4proto icmp icmp type echo-request"
			if p.proto != "icmp" {
				match = fmt.Sprintf("meta l4proto %s th dport %d", p.proto, p.port)
			}
			fmt.Fprintf(&nftText, "    iifname %q ip saddr %s ip daddr %s %s counter comment \"p%d\"\n", byKey[p.iface].dev, p.src, p.dst, match, i)
		}
		nftText.WriteString("  }\n")
	}
	nftText.WriteString("}\n")
	nftFile := filepath.Join(t.TempDir(), "probe.nft")
	if err := os.WriteFile(nftFile, []byte(nftText.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	l.in(l.router, "nft", "-f", nftFile)

	// fire every probe from its interface's host (each source address is put on the host's loopback first)
	byHost := map[string][]string{}
	srcs := map[string]map[netip.Addr]bool{}
	for _, p := range judged {
		hn := hosts[p.iface]
		if srcs[hn] == nil {
			srcs[hn] = map[netip.Addr]bool{}
		}
		if !srcs[hn][p.src] {
			srcs[hn][p.src] = true
			l.run("ip", "-n", hn, "addr", "replace", p.src.String()+"/32", "dev", "lo")
		}
		if byKey[p.iface].wan {
			l.run("ip", "-n", l.router, "route", "replace", p.src.String()+"/32", "via", hosts2addr(l, hn))
		}
		byHost[hn] = append(byHost[hn], fmt.Sprintf("%s,%s,%s,%d", p.proto, p.src, p.dst, p.port))
	}
	for hn, lines := range byHost {
		f := filepath.Join(t.TempDir(), "fire.txt")
		if err := os.WriteFile(f, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := l.helper(hn, "fire", f).CombinedOutput(); err != nil {
			t.Fatalf("firing from %s: %v %s", hn, err, out)
		}
	}

	// read the counters
	out := l.in(l.router, "nft", "list", "table", "inet", "dmzprobe")
	got := map[int]int{}
	re := regexp.MustCompile(`counter packets (\d+) bytes \d+ comment "p(\d+)"`)
	for _, mm := range re.FindAllStringSubmatch(out, -1) {
		n, _ := strconv.Atoi(mm[1])
		i, _ := strconv.Atoi(mm[2])
		got[i] += n
	}
	var bad, known []string
	for i, p := range judged {
		verdict := "block"
		if got[i] > 0 {
			verdict = "pass"
		}
		if verdict != p.want && ev.self(p.dst) { // the access to the box: dmzd's presets, not the export's rules, until Q-MIG-6 is decided
			known = append(known, fmt.Sprintf("%s %s -> %s:%d on %s: *Sense %s, dmzd %s", p.proto, p.src, p.dst, p.port, p.iface, p.want, verdict))
			continue
		}
		if verdict != p.want {
			bad = append(bad, fmt.Sprintf("%s %s %s -> %s:%d on %s (%s): *Sense %s by %s; dmzd %s", p.why, p.proto, p.src, p.dst, p.port,
				p.iface, byKey[p.iface].dev, p.want, p.by, verdict))
		}
	}
	sort.Strings(bad)
	var sk []string
	for k, v := range skipped {
		sk = append(sk, fmt.Sprintf("%d %s", v, k))
	}
	sort.Strings(sk)
	t.Logf("%s: %d probes judged, %d differ, %d differ only in the access to the box (Q-MIG-6); not judged: %s", filepath.Base(file), len(judged),
		len(bad), len(known), strings.Join(sk, "; "))
	for _, k := range known {
		t.Log("to the box (Q-MIG-6): " + k)
	}
	for _, b := range bad {
		if strict {
			t.Error(b)
		} else {
			t.Log("DIFFERS: " + b)
		}
	}
}

// hosts2addr is the address of a host namespace's eth0 (the router's next hop to it).
func hosts2addr(l *lab, ns string) string {
	out := l.in(ns, "ip", "-4", "-o", "addr", "show", "dev", "eth0")
	f := strings.Fields(out)
	for i, x := range f {
		if x == "inet" && i+1 < len(f) {
			a, _, _ := strings.Cut(f[i+1], "/")
			return a
		}
	}
	l.t.Fatalf("no address on eth0 in %s", ns)
	return ""
}

// tokenAddrs are addresses a network token names directly (an alias's items, an address, a network's first host), for picking probes.
func (s *sense) tokenAddrs(tok string) []netip.Addr {
	var out []netip.Addr
	var walk func(string, int)
	walk = func(t string, depth int) {
		if depth > 8 {
			return
		}
		if al, ok := s.aliases[t]; ok {
			for _, it := range al.items {
				walk(it, depth+1)
			}
			return
		}
		if p, ok := s.ifaces[t]; ok {
			out = append(out, p.Masked().Addr().Next().Next().Next())
			return
		}
		if a, err := netip.ParseAddr(t); err == nil && a.Is4() {
			out = append(out, a)
		}
		if p, err := netip.ParsePrefix(t); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked().Addr().Next().Next())
		}
	}
	walk(tok, 0)
	return out
}

// firstPort is the first port a port token names (0 for none or a token it cannot read).
func (s *sense) firstPort(tok string) int {
	tok = strings.TrimSpace(tok)
	if al, ok := s.aliases[tok]; ok && len(al.items) > 0 {
		return s.firstPort(al.items[0])
	}
	lo, _, _ := strings.Cut(strings.ReplaceAll(tok, ":", "-"), "-")
	n, _ := strconv.Atoi(lo)
	return n
}
