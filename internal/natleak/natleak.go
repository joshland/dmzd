// SPDX-License-Identifier: GPL-2.0-only

// Package natleak finds and deletes the conntrack entries that send a LAN source out of the WAN without a source NAT binding (R-NAT-9, report-84).
//
// Netfilter decides NAT once, on a flow's first packet. An entry that was created without NAT (or committed into the kernel by conntrackd without one)
// keeps every later packet of the flow un-NATed for as long as the flow refreshes it: a WireGuard keepalive never ends. The main ruleset drops such packets
// (R-NAT-8); deleting the entry lets the next packet create a fresh one, which the NAT rule translates.
//
// An entry is selected when all of these hold (IPv4; the NAT is IPv4 only, R-NAT-5):
//   - its original source is in the networks the `lan -> wan` NAT rule translates (model.LanNatNets, the lan_nets set);
//   - its original destination is not in them;
//   - its reply destination equals its original source (no source NAT) and its reply source equals its original destination (no destination NAT);
//   - its original destination is not in a network the configuration routes through a VPN tunnel (every peer's address and prefixes, Scope.Routed): at a
//     ruleset load or a takeover the tunnel's route may not be back yet, and the momentary route would name the WAN (report-99);
//   - the kernel routes its original destination out of the WAN interface (`ip -j route get <dst>`): a LAN host's flow to a VPN peer, to a network behind a
//     LAN router or to the box itself is routed without NAT on purpose and is never selected, and on a shared-WAN standby, which has no WAN device, nothing is.
//
// The delete names the whole original tuple and the reply destination (`conntrack -D ... -q <src>`), so the kernel itself deletes only an entry that is still
// without source NAT: a NATed entry, or one that was replaced by a NATed one in the meantime, is never touched.
package natleak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const (
	// MaxDelete bounds the deletes of one run; the rest is reported and left to the next run.
	MaxDelete = 256
	// MaxRoutes bounds the route lookups of one run (one per distinct destination).
	MaxRoutes = 256
	// MaxNamed is how many flows a report, a log line or a doctor finding names.
	MaxNamed = 5
	// Tag is the journal tag of every line the heal logs.
	Tag = "dmz-nat"
	// Counter is the named counter of the R-NAT-8 guard chain.
	Counter = "nat_leak"
)

// Scope is what the selection considers: the WAN device and the networks the NAT rule translates.
type Scope struct {
	Wan    string
	Nets   []netip.Prefix
	Routed []netip.Prefix // the IPv4 networks the configuration routes through a VPN tunnel: never selected, whatever the route says (report-99)
}

// ScopeOf is the scope of a model; ok is false when no `lan -> wan` NAT rule exists (no zone may reach the WAN), so there is nothing to heal.
func ScopeOf(m *model.Model) (Scope, bool) {
	nets := m.LanNatNets()
	if len(nets) == 0 {
		return Scope{}, false
	}
	var routed []netip.Prefix
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			routed = append(routed, model.Nets4(p.Networks())...)
		}
	}
	return Scope{Wan: m.Wan.Name, Nets: nets, Routed: routed}, true
}

func (s Scope) routed(a netip.Addr) bool {
	for _, p := range s.Routed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s Scope) in(a netip.Addr) bool {
	for _, p := range s.Nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Flow is one conntrack entry without NAT.
type Flow struct {
	Proto     string
	Src, Dst  netip.Addr
	Sport     int // 0 when the protocol has no ports
	Dport     int
	HasPorts  bool
	Unreplied bool
	ReplySrc  netip.Addr
	ReplyDst  netip.Addr
}

// String is `udp 10.0.0.5:51820 -> 198.51.100.7:51820`.
func (f Flow) String() string {
	if f.HasPorts {
		return fmt.Sprintf("%s %s:%d -> %s:%d", f.Proto, f.Src, f.Sport, f.Dst, f.Dport)
	}
	return fmt.Sprintf("%s %s -> %s", f.Proto, f.Src, f.Dst)
}

// DeleteArgv is the conntrack command that deletes this entry and only while it is without source NAT: the original tuple and `-q <orig src>` (the reply
// destination). A protocol with ports names them; one without (icmp, gre, ...) is matched on the addresses alone, which still selects only entries of this
// pair without source NAT.
func (f Flow) DeleteArgv() []string {
	argv := []string{"conntrack", "-D"}
	if f.HasPorts {
		argv = append(argv, "-p", f.Proto)
	}
	argv = append(argv, "-s", f.Src.String(), "-d", f.Dst.String(), "-q", f.Src.String())
	if f.HasPorts {
		argv = append(argv, "--sport", strconv.Itoa(f.Sport), "--dport", strconv.Itoa(f.Dport))
	}
	return argv
}

var portProtos = map[string]bool{"tcp": true, "udp": true, "sctp": true, "dccp": true, "udplite": true}

// entry is the part of one `conntrack -L` line the selection needs: the protocol name, the original and the reply tuple, the flags.
type entry struct {
	proto       string
	orig, reply map[string]string
	unreplied   bool
}

// parseLine reads `[ipv4 2] <proto> <num> [<ttl>] [<state>] src= dst= [sport= dport=|type= code= id=] ... src= dst= ... [FLAGS] ...`; false when the line
// is not an entry (the summary line, an empty one).
func parseLine(line string) (entry, bool) {
	f := strings.Fields(line)
	if len(f) > 1 && (f[0] == "ipv4" || f[0] == "ipv6") {
		f = f[2:]
	}
	if len(f) < 3 {
		return entry{}, false
	}
	if _, err := strconv.Atoi(f[1]); err != nil {
		return entry{}, false
	}
	e := entry{proto: f[0], orig: map[string]string{}, reply: map[string]string{}}
	var cur map[string]string
	tuples := 0
	for _, t := range f[2:] {
		if t == "[UNREPLIED]" {
			e.unreplied = true
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		if k == "src" {
			tuples++
			switch tuples {
			case 1:
				cur = e.orig
			case 2:
				cur = e.reply
			default:
				cur = nil
			}
		}
		if cur != nil {
			if _, seen := cur[k]; !seen {
				cur[k] = v
			}
		}
	}
	return e, e.orig["src"] != "" && e.reply["src"] != ""
}

// forwardable reports whether a flow to dst can be routed to the WAN at all: not a multicast (IGMP reports to 224.0.0.22 from the box's own LAN address, the
// bed's V5.off), the limited broadcast or a link-local address (R-NAT-9).
func forwardable(dst netip.Addr) bool {
	return !(dst.IsMulticast() || dst.IsLinkLocalUnicast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}))
}

// Candidates parses `conntrack -L -o extended` (or plain `conntrack -L`) and returns the IPv4 entries from a translated network to elsewhere that carry
// no NAT at all (the address rules of the package comment, without the route).
func Candidates(out string, s Scope) []Flow {
	var res []Flow
	for _, line := range strings.Split(out, "\n") {
		e, ok := parseLine(line)
		if !ok {
			continue
		}
		src, err1 := netip.ParseAddr(e.orig["src"])
		dst, err2 := netip.ParseAddr(e.orig["dst"])
		rsrc, err3 := netip.ParseAddr(e.reply["src"])
		rdst, err4 := netip.ParseAddr(e.reply["dst"])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || !src.Is4() || !dst.Is4() {
			continue
		}
		if !s.in(src) || s.in(dst) || s.routed(dst) || rdst != src || rsrc != dst {
			continue
		}
		if !forwardable(dst) { // a multicast, broadcast or link-local destination never goes out of the WAN, whatever `ip route get` says (the default route)
			continue
		}
		f := Flow{Proto: e.proto, Src: src, Dst: dst, ReplySrc: rsrc, ReplyDst: rdst, Unreplied: e.unreplied}
		sp, err5 := strconv.Atoi(e.orig["sport"])
		dp, err6 := strconv.Atoi(e.orig["dport"])
		if portProtos[e.proto] && err5 == nil && err6 == nil {
			f.HasPorts, f.Sport, f.Dport = true, sp, dp
		}
		res = append(res, f)
	}
	return res
}

// RouteDev reads the device of `ip -j route get <dst>`; "" when the answer has none (unreachable, a blackhole).
func RouteDev(out string) string {
	var r []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal([]byte(out), &r) != nil || len(r) == 0 {
		return ""
	}
	return r[0].Dev
}

// Exec runs a command and returns its stdout; err when it could not run or exited non-zero (the message then carries stderr).
type Exec func(ctx context.Context, argv ...string) (string, error)

// Report is the outcome of one run.
type Report struct {
	Why       string
	Found     []Flow // the selected entries, in the table's order
	Deleted   int
	Failed    []string // one line per delete that failed
	Truncated bool     // more than MaxDelete entries or MaxRoutes destinations: the rest waits for the next run
	// Where the time of the run went (Q-HA-47 correction: the heal is the long step of a takeover): the table dump and its size, the route lookups and
	// how many destinations, the deletes. Load is the caller's (dmzctl reads and resolves the configuration first); 0 when it did not measure.
	Load, Dump, Routes, Delete time.Duration
	Entries, Lookups           int
}

// Timing is the split of the run, for the journal line: "(load 12 ms, dump 3 ms for 410 entries, routes 40 ms for 12 destinations, delete 1 ms)".
func (r Report) Timing() string {
	ms := func(d time.Duration) int64 { return d.Milliseconds() }
	return fmt.Sprintf("(load %d ms, dump %d ms for %d entries, routes %d ms for %d destinations, delete %d ms)",
		ms(r.Load), ms(r.Dump), r.Entries, ms(r.Routes), r.Lookups, ms(r.Delete))
}

// Names is up to MaxNamed flows, then "and N more".
func (r Report) Names() string {
	var s []string
	for i, f := range r.Found {
		if i == MaxNamed {
			s = append(s, fmt.Sprintf("and %d more", len(r.Found)-MaxNamed))
			break
		}
		s = append(s, f.String())
	}
	return strings.Join(s, ", ")
}

// Select keeps the candidates whose destination the kernel routes out of the WAN, looking each distinct destination up once (at most MaxRoutes).
func Select(ctx context.Context, run Exec, s Scope, cands []Flow) (found []Flow, truncated bool) {
	dev := map[netip.Addr]string{}
	for _, f := range cands {
		d, ok := dev[f.Dst]
		if !ok {
			if len(dev) == MaxRoutes {
				truncated = true
				continue
			}
			out, err := run(ctx, "ip", "-j", "route", "get", f.Dst.String())
			if err == nil {
				d = RouteDev(out)
			}
			dev[f.Dst] = d
		}
		if d == s.Wan {
			found = append(found, f)
		}
	}
	return found, truncated
}

// Find reads the conntrack table and selects the entries; it changes nothing (the self-test and the doctor use it).
func Find(ctx context.Context, run Exec, s Scope) (Report, error) {
	t0 := time.Now()
	out, err := run(ctx, "conntrack", "-L", "-o", "extended")
	dump := time.Since(t0)
	if err != nil {
		return Report{Dump: dump}, fmt.Errorf("conntrack -L: %w", err)
	}
	cands := Candidates(out, s)
	t1 := time.Now()
	found, trunc := Select(ctx, run, s, cands)
	r := Report{Found: found, Truncated: trunc, Dump: dump, Routes: time.Since(t1), Entries: strings.Count(out, "\n")}
	dst := map[netip.Addr]bool{}
	for _, f := range cands {
		dst[f.Dst] = true
	}
	r.Lookups = min(len(dst), MaxRoutes)
	return r, nil
}

// Heal finds the entries and deletes them (at most MaxDelete), then writes one journal line (tag dmz-nat) when it found any: why it ran, how many it
// deleted, the flows (MaxNamed of them). It writes nothing when there was nothing to do, so a caller may run it at every event.
func Heal(ctx context.Context, run Exec, s Scope, why string) (Report, error) {
	return HealTimed(ctx, run, s, why, 0, nil)
}

// HealTimed is Heal for a caller that measured its own load time first (dmzctl reads the configuration), so the journal line carries it. logf, when
// not nil, takes the line instead of logger(1): a takeover step must not wait on the journal (R-HA-56, report-129).
func HealTimed(ctx context.Context, run Exec, s Scope, why string, load time.Duration, logf func(string)) (Report, error) {
	r, err := Find(ctx, run, s)
	r.Why, r.Load = why, load
	if err != nil {
		logLine(ctx, run, logf, fmt.Sprintf("nat-heal (%s): the conntrack table cannot be read: %v", why, err))
		return r, err
	}
	t0 := time.Now()
	for i, f := range r.Found {
		if i == MaxDelete {
			r.Truncated = true
			break
		}
		if _, err := run(ctx, f.DeleteArgv()...); err != nil {
			// conntrack exits 1 when nothing matched: the entry expired or was replaced by a NATed one in the meantime. Not a failure.
			if !strings.Contains(err.Error(), "0 flow entries") {
				r.Failed = append(r.Failed, f.String()+": "+firstLine(err.Error()))
			}
			continue
		}
		r.Deleted++
	}
	if len(r.Found) > 0 {
		r.Delete = time.Since(t0)
		logLine(ctx, run, logf, r.Summary()+" "+r.Timing())
	}
	return r, nil
}

// LogTiming writes the summary and the split to the journal whatever was found: the HA notify step and the dhcpcd hook ask for it (`--why`), so the
// time of every heal on a takeover path is on record. The daemon's own heal, which runs at every counter look, does not.
func LogTiming(ctx context.Context, run Exec, r Report, logf func(string)) {
	if len(r.Found) == 0 {
		logLine(ctx, run, logf, r.Summary()+" "+r.Timing())
	}
}

// Summary is the one line a run reports.
func (r Report) Summary() string {
	if len(r.Found) == 0 {
		return fmt.Sprintf("nat-heal (%s): no conntrack entry leaves the WAN without NAT", r.Why)
	}
	s := fmt.Sprintf("nat-heal (%s): %d conntrack entries left the WAN with a LAN source and no NAT (R-NAT-9, report-84); deleted %d: %s",
		r.Why, len(r.Found), r.Deleted, r.Names())
	if len(r.Failed) > 0 {
		s += fmt.Sprintf("; %d deletes failed: %s", len(r.Failed), strings.Join(r.Failed, "; "))
	}
	if r.Truncated {
		s += "; more remain for the next run"
	}
	return s
}

func logLine(ctx context.Context, run Exec, logf func(string), line string) {
	if logf != nil {
		logf(line)
		return
	}
	_, _ = run(ctx, "logger", "-t", Tag, line)
}

func firstLine(s string) string { l, _, _ := strings.Cut(strings.TrimSpace(s), "\n"); return l }

// Watch decides when the daemon heals (R-NAT-9): at the first look after it starts, and whenever the nat_leak counter rose since the last look (a packet
// was dropped by the guard, so an entry without NAT exists now). At most once per MinInterval, so a counter that rises every second does not run conntrack
// every second; the next look after the interval catches up.
type Watch struct {
	last    float64
	seen    bool
	pending bool
	at      time.Time
}

// MinInterval is the shortest time between two heals the watch asks for.
const MinInterval = 10 * time.Second

// Due records the counter (ok false when it cannot be read) and reports whether to heal now.
func (w *Watch) Due(now time.Time, count float64, ok bool) bool {
	if !w.seen {
		w.seen, w.pending = true, true
	} else if ok && count > w.last {
		w.pending = true
	}
	if ok {
		w.last = count
	}
	if !w.pending || (!w.at.IsZero() && now.Sub(w.at) < MinInterval) {
		return false
	}
	w.pending, w.at = false, now
	return true
}
