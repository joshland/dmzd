// SPDX-License-Identifier: GPL-2.0-only

package doctor

// The MTU checks of `dmzctl doctor` (Q-NET-4, F-13, R-DOC-1 to R-DOC-5). Three kinds of check, all read-only:
//
//  1. the kernel's MTU of every interface against what the config allows (links, zone interfaces, VLANs, WireGuard tunnels, 6in4, the HA link, the overlays),
//  2. DF ping sweeps (binary search from the floor to the link MTU) to the box's own endpoints and the WAN gateway,
//  3. the same sweep to the internet targets, both families, only when `dmzctl doctor` runs (the daemon passes no MTUEnv).
//
// Everything outside the process (ip, ping, nft) goes through MTUEnv.Run, so the checks are tested without root and without a network.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// MTUEnv is what the MTU checks use. A nil MTUEnv in Env skips them all. Probe false reads the kernel's link MTUs only (no packet is sent);
// Internet false leaves the internet targets out (the own-endpoint sweeps still run).
type MTUEnv struct {
	Run      apply.Runner
	Probe    bool
	Internet bool
}

// Floors of the sweep: the smallest IPv4 datagram every host must take (RFC 791, 576 is the classic floor) and the IPv6 minimum link MTU (RFC 8200).
const (
	floorV4 = 576
	floorV6 = 1280
)

// IP and ICMP header sizes: `ping -s N` sends N bytes of ICMP payload, so the packet is N + 8 + the IP header.
const (
	hdrV4 = 20 + 8
	hdrV6 = 40 + 8
)

// kernelLink is one line of `ip -j -d link show`.
type kernelLink struct {
	Name   string
	MTU    int
	Kind   string // info_kind: vlan, wireguard, sit, bond, bridge, ... "" for a plain NIC
	Parent string // the `link` of a VLAN
}

func parseLinks(js string) (map[string]kernelLink, error) {
	var rows []struct {
		Ifname   string `json:"ifname"`
		MTU      int    `json:"mtu"`
		Link     string `json:"link"`
		Linkinfo struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err := json.Unmarshal([]byte(js), &rows); err != nil {
		return nil, err
	}
	out := map[string]kernelLink{}
	for _, r := range rows {
		out[r.Ifname] = kernelLink{Name: r.Ifname, MTU: r.MTU, Kind: r.Linkinfo.Kind, Parent: r.Link}
	}
	return out, nil
}

func (e *MTUEnv) run(ctx context.Context, argv ...string) apply.Result {
	return e.Run.Run(ctx, apply.Cmd{Argv: argv})
}

// readLinks reads the kernel's links in the host namespace, or in netns ns when it is not "".
func (e *MTUEnv) readLinks(ctx context.Context, ns string) (map[string]kernelLink, error) {
	argv := []string{"ip", "-j", "-d", "link", "show"}
	if ns != "" {
		argv = []string{"ip", "-n", ns, "-j", "-d", "link", "show"}
	}
	r := e.run(ctx, argv...)
	if !r.OK() {
		return nil, fmt.Errorf("%s: %v", strings.Join(argv, " "), firstNonNil(r.Err, strings.TrimSpace(r.Stderr)))
	}
	return parseLinks(r.Stdout)
}

func firstNonNil(err error, s string) any {
	if err != nil {
		return err
	}
	if s == "" {
		return "failed"
	}
	return s
}

// ---- expected MTUs from the config

// declaredMTU is the MTU the config gives a declared link (R-CFG-42): its `mtu`, else the VLAN's parent's, else 1500.
func declaredMTU(m *model.Model, name string, depth int) (int, bool) {
	for _, l := range m.Links {
		if l.Name != name {
			continue
		}
		if l.MTU != nil {
			return int(*l.MTU), true
		}
		if l.Kind == "vlan" && l.Parent != nil && depth < 4 {
			// a VLAN device takes its parent's MTU; the 4-byte tag rides outside it (802.1Q frame = MTU + 18 + 4), so the parent is the limit
			if p, ok := declaredMTU(m, *l.Parent, depth+1); ok {
				return p, true
			}
		}
		return 1500, true
	}
	return 1500, false
}

// explicitMTU reports whether name is a declared link with an `mtu` of its own (not one taken from a VLAN's parent or the default).
func explicitMTU(m *model.Model, name string) bool {
	for _, l := range m.Links {
		if l.Name == name {
			return l.MTU != nil
		}
	}
	return false
}

// wgOverhead is WireGuard's per-packet cost over its underlay: 60 bytes over IPv4, 80 over IPv6 (outer IP 20/40, UDP 8, WireGuard header 32).
func wgOverhead(v6 bool) int {
	if v6 {
		return 80
	}
	return 60
}

// ifaceRow is one interface to compare: Want is the MTU the config gives (Exact) or the most it allows (a ceiling, for a tunnel).
type ifaceRow struct {
	Name, What string
	Netns      string
	Want       int
	Exact      bool
	Why        string // the rule behind a ceiling
}

// expectedRows lists every interface of the model with its expected MTU, against the host links (and each namespace's for the tunnels).
func expectedRows(m *model.Model, host map[string]kernelLink) []ifaceRow {
	var rows []ifaceRow
	seen := map[string]bool{}
	add := func(r ifaceRow) {
		key := r.Netns + "/" + r.Name
		if r.Name == "" || seen[key] {
			return
		}
		seen[key] = true
		rows = append(rows, r)
	}
	zoneRow := func(name, what string) {
		w, _ := declaredMTU(m, name, 0)
		add(ifaceRow{Name: name, What: what, Want: w, Exact: true})
	}
	for _, l := range m.Links {
		w, _ := declaredMTU(m, l.Name, 0)
		add(ifaceRow{Name: l.Name, What: "declared " + l.Kind + " link", Want: w, Exact: true})
	}
	if m.Wan != nil {
		zoneRow(m.Wan.Name, "WAN")
	}
	for _, l := range m.Lans {
		zoneRow(l.Name, "LAN zone "+l.Zone)
	}
	if m.Ha != nil {
		zoneRow(m.Ha.Link.Name, "HA link")
	}
	under := 1500
	if m.Wan != nil {
		if k, ok := host[m.Wan.Name]; ok {
			under = k.MTU
		}
	}
	if m.Wan != nil && m.Wan.IPv6 != nil && m.Wan.IPv6.Tunnel != nil {
		t := m.Wan.IPv6.Tunnel
		add(ifaceRow{Name: m.Wan.TunnelName(), What: "6in4 tunnel", Want: int(t.MTU), Exact: true, Why: "wan.ipv6.tunnel.mtu"})
		// the tunnel also has to fit its underlay: IPv4 + 20 bytes
		if int(t.MTU)+20 > under {
			add(ifaceRow{Name: m.Wan.TunnelName() + "#underlay", What: "6in4 tunnel", Want: under - 20, Why: fmt.Sprintf("the WAN MTU %d minus the 20-byte IPv4 header of 6in4", under)})
		}
	}
	wanV6 := m.Wan != nil && m.Wan.IPv6 != nil
	for _, ns := range m.Namespaces {
		for _, t := range ns.Tunnels {
			ov := wgOverhead(wanV6)
			add(ifaceRow{Name: t.Name, Netns: ns.Name, What: "WireGuard tunnel", Want: under - ov,
				Why: fmt.Sprintf("the WAN MTU %d minus WireGuard's %d bytes over IPv%d", under, ov, map[bool]int{false: 4, true: 6}[wanV6])})
		}
	}
	if m.Admin != nil {
		for _, p := range m.Admin.Paths {
			u, ok := host[p.Underlay]
			if !ok {
				u = kernelLink{MTU: 1500}
			}
			ov := wgOverhead(p.Endpoint == nil || !p.Endpoint.Is4())
			add(ifaceRow{Name: p.Iface, What: "admin overlay " + p.Name, Want: u.MTU - ov,
				Why: fmt.Sprintf("the underlay %s MTU %d minus WireGuard's %d bytes", p.Underlay, u.MTU, ov)})
		}
	}
	if m.Ha != nil && m.Ha.Overlay != nil {
		o := m.Ha.Overlay
		u, ok := host[o.Underlay]
		if !ok {
			u = kernelLink{MTU: 1500}
		}
		add(ifaceRow{Name: o.Iface, What: "HA overlay", Want: u.MTU - wgOverhead(true),
			Why: fmt.Sprintf("the HA link %s MTU %d minus WireGuard's 80 bytes over IPv6 link-local", o.Underlay, u.MTU)})
	}
	return rows
}

// checkLinkMTUs is part 1: the kernel's MTU of every interface against the config.
func checkLinkMTUs(m *model.Model, host map[string]kernelLink, nsLinks map[string]map[string]kernelLink) []Finding {
	var out []Finding
	for _, r := range expectedRows(m, host) {
		links := host
		where := ""
		if r.Netns != "" {
			links, where = nsLinks[r.Netns], " (netns "+r.Netns+")"
		}
		name := strings.TrimSuffix(r.Name, "#underlay")
		k, ok := links[name]
		check := "mtu.link " + name
		if !ok {
			// a link that is absent is not an MTU fault: the apply and the service checks say so
			out = append(out, Finding{Check: check, Level: OK, Text: r.What + " " + name + where + " is not present: no MTU to compare"})
			continue
		}
		switch {
		case r.Exact && k.MTU > r.Want:
			fix := fmt.Sprintf("Set the MTU on the link, or declare it under `links:` (mtu: %d)", r.Want)
			if explicitMTU(m, name) {
				// report-138, Q-LINK-4 C: the declaration is there; networkd sets it when it configures the link
				fix = fmt.Sprintf("The configuration declares mtu %d for %s: `dmzctl apply` sets it (networkd reconfigures the link); a member of a bond or bridge takes its master's MTU, and a link networkd does not configure takes the declared value at the next boot", r.Want, name)
			}
			out = append(out, Finding{Check: check, Level: Defect, Alert: "AL-NET-1",
				Text: fmt.Sprintf("%s %s has MTU %d, above the configured %d%s: packets the path cannot carry are sent and dropped (a TLS handshake hangs). %s", r.What, name, k.MTU, r.Want, why(r), fix)})
		case r.Exact && k.MTU < r.Want:
			out = append(out, Finding{Check: check, Level: Warn, Alert: "AL-NET-6",
				Text: fmt.Sprintf("%s %s has MTU %d, below the configured %d%s: it works but fragments or clamps more than it has to", r.What, name, k.MTU, r.Want, why(r))})
		case !r.Exact && k.MTU > r.Want:
			out = append(out, Finding{Check: check, Level: Defect, Alert: "AL-NET-1",
				Text: fmt.Sprintf("%s %s has MTU %d, above the %d its underlay allows (%s): the tunnel's packets do not fit in the underlay and are fragmented or dropped", r.What, name, k.MTU, r.Want, r.Why)})
		default:
			out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("%s %s%s: MTU %d", r.What, name, where, k.MTU)})
		}
	}
	// a VLAN above its parent cannot exist in the kernel, but a VLAN on a NIC the config did not declare can be set above it by hand: report the pair
	var names []string
	for n := range host {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		k := host[n]
		if p, ok := host[k.Parent]; ok && k.Kind == "vlan" && k.MTU > p.MTU {
			out = append(out, Finding{Check: "mtu.link " + n, Level: Defect, Alert: "AL-NET-1",
				Text: fmt.Sprintf("VLAN %s has MTU %d, above its parent %s (%d)", n, k.MTU, k.Parent, p.MTU)})
		}
	}
	return out
}

func why(r ifaceRow) string {
	if r.Why == "" {
		return ""
	}
	return " (" + r.Why + ")"
}

// ---- the MSS clamp

// checkClamp is the missing-clamp finding: a forwarding path whose two ends have different MTUs needs a TCP MSS clamp (or working PMTUD) or a large
// segment is dropped silently. The ruleset is read from the kernel (`nft list ruleset`); dmzd renders a clamp on its tunnels (R-FW-6 area).
func checkClamp(ctx context.Context, e *MTUEnv, m *model.Model, host map[string]kernelLink) []Finding {
	type pair struct{ in, out string }
	var pairs []pair
	var egress []string
	if m.Wan != nil {
		egress = append(egress, m.Wan.Name)
		if m.Wan.IPv6 != nil && m.Wan.IPv6.Tunnel != nil {
			egress = append(egress, m.Wan.TunnelName())
		}
	}
	for _, l := range m.Lans {
		for _, o := range egress {
			a, aok := host[l.Name]
			b, bok := host[o]
			if aok && bok && a.MTU != b.MTU {
				pairs = append(pairs, pair{l.Name, o})
			}
		}
	}
	if len(pairs) == 0 {
		return []Finding{{Check: "mtu.clamp", Level: OK, Text: "no forwarding path between a zone and the WAN has unequal MTUs: no clamp needed"}}
	}
	r := e.run(ctx, "nft", "list", "ruleset")
	if !r.OK() {
		return []Finding{{Check: "mtu.clamp", Level: Warn, Text: "forwarding paths with unequal MTUs exist but the ruleset could not be read to look for an MSS clamp: " + fmt.Sprint(firstNonNil(r.Err, strings.TrimSpace(r.Stderr)))}}
	}
	var out []Finding
	for _, p := range pairs {
		if clampCovers(r.Stdout, p.in, p.out) {
			out = append(out, Finding{Check: "mtu.clamp " + p.in + "-" + p.out, Level: OK,
				Text: fmt.Sprintf("%s (MTU %d) and %s (MTU %d) differ and an MSS clamp is in the ruleset", p.in, host[p.in].MTU, p.out, host[p.out].MTU)})
			continue
		}
		out = append(out, Finding{Check: "mtu.clamp " + p.in + "-" + p.out, Level: Warn, Alert: "AL-NET-4",
			Text: fmt.Sprintf("%s has MTU %d and %s has MTU %d, and no `tcp option maxseg size set` rule covers the path: TCP through the box relies on path MTU discovery alone, which a filtered ICMP \"too big\" breaks", p.in, host[p.in].MTU, p.out, host[p.out].MTU)})
	}
	return out
}

// clampCovers: a maxseg-setting rule that names neither an input nor an output interface covers every path; one that names an interface covers a path through it.
func clampCovers(ruleset string, devs ...string) bool {
	for _, line := range strings.Split(ruleset, "\n") {
		if !strings.Contains(line, "maxseg size set") {
			continue
		}
		if !strings.Contains(line, "iifname") && !strings.Contains(line, "oifname") && !strings.Contains(line, "iif ") && !strings.Contains(line, "oif ") {
			return true
		}
		for _, d := range devs {
			if strings.Contains(line, `"`+d+`"`) {
				return true
			}
		}
	}
	return false
}

// ---- DF ping sweeps

// outcome of one DF ping.
type outcome int

const (
	reply    outcome = iota // an echo reply came back
	tooBig                  // the kernel or a router said the packet is too big
	silent                  // nothing came back
	noPing                  // ping could not be run
	localErr                // ping ran but refused before sending (exit 2: an invalid argument, no route on this node): never "no answer"
)

// target is one address to sweep. Hi is the egress link's MTU (the top of the sweep), Netns is where to run ping from ("" for the host).
type target struct {
	Label string
	Addr  netip.Addr
	Netns string
	Hi    int
}

func (t target) floor() int {
	if t.Addr.Is4() {
		return floorV4
	}
	return floorV6
}

// ping sends one DF ping whose IP packet is size bytes: `ping -M do -s <size minus headers>` (`-6` for IPv6).
func (e *MTUEnv) ping(ctx context.Context, t target, size int) (outcome, string) {
	hdr, fam := hdrV4, []string{}
	if t.Addr.Is6() {
		hdr, fam = hdrV6, []string{"-6"}
	}
	argv := []string{"ping"}
	argv = append(argv, fam...)
	argv = append(argv, "-n", "-c", "1", "-W", "1", "-M", "do", "-s", strconv.Itoa(size-hdr), t.Addr.String())
	if t.Netns != "" {
		argv = append([]string{"ip", "netns", "exec", t.Netns}, argv...)
	}
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	r := e.run(pctx, argv...)
	text := r.Stdout + r.Stderr
	switch {
	case r.Err != nil && pctx.Err() == nil:
		return noPing, r.Err.Error()
	case r.Code == 0 && r.Err == nil:
		return reply, ""
	case strings.Contains(text, "message too long") || strings.Contains(text, "Frag needed") || strings.Contains(text, "Packet too big"):
		return tooBig, text
	case r.Code == 2: // R-DOC-2 (report-82): iputils exits 1 when no reply came and 2 on any other error, such as `connect: Network is unreachable`
		return localErr, firstText(r.Stderr, r.Stdout)
	}
	return silent, ""
}

// firstText is the first non-empty line of the texts, in order.
func firstText(texts ...string) string {
	for _, t := range texts {
		for _, l := range strings.Split(t, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				return l
			}
		}
	}
	return "exit status 2"
}

// sweepTries is how often a size that got no answer is probed before it counts as too big (R-DOC-2); an explicit "too big" counts at once.
const sweepTries = 3

// sweepResult: Largest is the biggest IP packet that went through (0 when nothing did), Answered whether the target answered at all, Err why ping could not run,
// Local why nothing was sent although ping ran (a local error of ping, or a size below the smallest packet): never "no answer" (R-DOC-2, report-82).
type sweepResult struct {
	Largest  int
	Answered bool
	Err      string
	Local    string
	Probes   int
}

// minPacket is the smallest packet ping can send to t: the headers with no payload (`-s 0`).
func (t target) minPacket() int {
	if t.Addr.Is4() {
		return hdrV4
	}
	return hdrV6
}

// sweep finds the largest DF packet between the floor and Hi that gets an answer: Hi first (the common case is one probe), then the floor (no answer at
// the floor is "no answer from the target", never an MTU fault), then a binary search.
func (e *MTUEnv) sweep(ctx context.Context, t target) sweepResult {
	var res sweepResult
	try := func(size int) outcome { // a size without any answer is tried sweepTries times: one lost reply on a loaded path is not "too big" (rig runs 808, 809)
		var o outcome
		for i := 0; i < sweepTries; i++ {
			res.Probes++
			var msg string
			switch o, msg = e.ping(ctx, t, size); o {
			case noPing:
				res.Err = msg
			case localErr:
				res.Local = "ping failed on this node, nothing was sent: " + msg + " (not silence from the target, not an MTU fault)"
			}
			if o != silent {
				return o
			}
		}
		return o
	}
	hi, lo := t.Hi, t.floor()
	if hi < t.minPacket() { // R-DOC-2 (report-82): never a size below the smallest packet (an absent link reads as MTU 0, `-s -28`)
		res.Local = fmt.Sprintf("not probed: the egress MTU is %d, below the smallest ping packet of %d bytes (is the link present?)", hi, t.minPacket())
		return res
	}
	if hi <= lo { // a link below the floor: probe it as it is
		lo = hi
	}
	switch try(hi) {
	case reply:
		return sweepResult{Largest: hi, Answered: true, Probes: res.Probes}
	case noPing, localErr:
		return res
	}
	if lo == hi || try(lo) != reply {
		return res
	}
	res.Answered = true
	good, bad := lo, hi
	for bad-good > 1 {
		mid := (good + bad) / 2
		if try(mid) == reply {
			good = mid
		} else {
			bad = mid
		}
	}
	res.Largest = good
	return res
}

// ---- the targets

// ownTargets are the box's own endpoints (part 2): the HA peer (over the link and, in link-local mode, the overlay), each tunnel's far end, each overlay peer,
// the WAN gateway and the LAN neighbours that answer.
func ownTargets(ctx context.Context, e *MTUEnv, m *model.Model, host map[string]kernelLink, nsLinks map[string]map[string]kernelLink) []target {
	var out []target
	mtu := func(name string) int {
		if k, ok := host[name]; ok {
			return k.MTU
		}
		return 0
	}
	add := func(label string, a netip.Addr, ns string, hi int) {
		if a.IsValid() && hi > 0 {
			out = append(out, target{Label: label, Addr: a, Netns: ns, Hi: hi})
		}
	}
	if m.Ha != nil {
		add("HA peer "+m.Ha.Peer.String()+" over "+m.Ha.Link.Name, m.Ha.Peer, "", mtu(m.Ha.Link.Name))
		if o := m.Ha.Overlay; o != nil {
			add("HA overlay peer "+o.Peer.String(), o.Peer, "", mtu(o.Iface))
		}
	}
	if m.Admin != nil {
		for _, p := range m.Admin.Paths {
			add("admin overlay peer "+p.Peer.String()+" over "+p.Iface, p.Peer, "", mtu(p.Iface))
		}
	}
	if m.Wan != nil {
		if m.Wan.IPv6 != nil && m.Wan.IPv6.Tunnel != nil {
			t := m.Wan.IPv6.Tunnel
			add("6in4 tunnel far end "+t.Server6.String(), t.Server6, "", mtu(m.Wan.TunnelName()))
		}
		if gw := wanGateway(ctx, e, m); gw.IsValid() {
			add("WAN gateway "+gw.String(), gw, "", mtu(m.Wan.Name))
		}
	}
	for _, ns := range m.Namespaces {
		for _, t := range ns.Tunnels {
			for _, p := range t.Peers {
				if p.IP != nil {
					add("tunnel "+t.Name+" peer "+p.Name+" "+p.IP.String(), *p.IP, ns.Name, nsLinks[ns.Name][t.Name].MTU)
				}
			}
		}
	}
	for _, l := range m.Lans {
		for _, c := range lanNeighbours(ctx, e, l.Name) {
			add("LAN client "+c.String()+" on "+l.Name, c, "", mtu(l.Name))
		}
	}
	return out
}

// wanGateway is wan.gateway, else the default route's next hop (a DHCP WAN).
func wanGateway(ctx context.Context, e *MTUEnv, m *model.Model) netip.Addr {
	if m.Wan.Gateway != nil {
		return *m.Wan.Gateway
	}
	r := e.run(ctx, "ip", "-4", "route", "show", "default", "dev", m.Wan.Name)
	f := strings.Fields(r.Stdout)
	for i, w := range f {
		if w == "via" && i+1 < len(f) {
			a, _ := netip.ParseAddr(f[i+1])
			return a
		}
	}
	return netip.Addr{}
}

// lanNeighbours are the IPv4 neighbours of a zone interface that answered ARP recently (REACHABLE or STALE), the clients the sweep can ask.
func lanNeighbours(ctx context.Context, e *MTUEnv, dev string) []netip.Addr {
	r := e.run(ctx, "ip", "-4", "neigh", "show", "dev", dev)
	var out []netip.Addr
	for _, line := range strings.Split(r.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !(strings.HasSuffix(strings.TrimSpace(line), "REACHABLE") || strings.HasSuffix(strings.TrimSpace(line), "STALE")) {
			continue
		}
		if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	return out
}

// checkOwnPaths is part 2: a DF sweep to each of the box's own endpoints. Largest below the egress MTU is a defect (AL-NET-2), a LAN client a warning (AL-NET-7: the
// client's own MTU is its business, but a zone MTU above it is what hangs TLS), no answer at the floor "no answer from the target".
func checkOwnPaths(ctx context.Context, e *MTUEnv, ts []target) []Finding {
	var out []Finding
	for _, t := range ts {
		check := "mtu.path " + t.Label
		r := e.sweep(ctx, t)
		out = append(out, sweepFinding(check, t, r, strings.HasPrefix(t.Label, "LAN client"))...)
	}
	return out
}

func sweepFinding(check string, t target, r sweepResult, client bool) []Finding {
	switch {
	case r.Err != "":
		return []Finding{{Check: check, Level: Warn, Text: "cannot run ping: " + r.Err}}
	case r.Local != "" && !r.Answered:
		return []Finding{{Check: check, Level: Warn, Text: r.Local}}
	case !r.Answered:
		return []Finding{{Check: check, Level: Warn, Text: fmt.Sprintf("no answer from the target %s (not an MTU fault: it may be down or drop ICMP)", t.Addr)}}
	case r.Largest >= t.Hi:
		return []Finding{{Check: check, Level: OK, Text: fmt.Sprintf("largest DF packet %d: the whole link MTU passes", r.Largest)}}
	case client:
		return []Finding{{Check: check, Level: Warn, Alert: "AL-NET-7",
			Text: fmt.Sprintf("the largest DF packet this client takes is %d, the zone's MTU is %d: the client's MTU is lower than the zone's, so a full-size packet to it is lost (set the client MTU from DHCP option 26 or lower the zone's MTU)", r.Largest, t.Hi)}}
	}
	return []Finding{{Check: check, Level: Defect, Alert: "AL-NET-2",
		Text: fmt.Sprintf("the largest DF packet that gets through is %d, the link MTU is %d: something on this path carries less than the link says (a switch, a tunnel, a router); full-size packets are dropped", r.Largest, t.Hi)}}
}

// ---- the internet probe

// internetTargets splits the effective targets by family.
func internetTargets(m *model.Model) (v4, v6 []netip.Addr) {
	for _, a := range m.EffectiveMTUTargets() {
		a = a.Unmap()
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return
}

// checkInternet is part 3. IPv4 goes out of the WAN; IPv6 goes through the 6in4 tunnel when the WAN's IPv6 is one, and there the largest packet must equal the tunnel
// MTU: the probe doubles as the tunnel configuration check (a wrong `mtu`, a filtered ICMPv6 "packet too big", a black-holed path).
func checkInternet(ctx context.Context, e *MTUEnv, m *model.Model, host map[string]kernelLink) []Finding {
	v4, v6 := internetTargets(m)
	if len(v4)+len(v6) == 0 {
		return []Finding{{Check: "mtu.internet", Level: OK, Text: "switched off: doctor.mtu_target is an empty list"}}
	}
	if m.Wan == nil {
		return nil
	}
	// R-DOC-4 (report-82): no WAN link, no internet path from here, and no ping is sent. On a shared-WAN standby that is by design: the peer holds the WAN.
	if _, ok := host[m.Wan.Name]; !ok {
		if m.Ha != nil && m.Ha.Shared != nil {
			return []Finding{{Check: "mtu.internet", Level: OK, Text: fmt.Sprintf(
				"this node stands by: the WAN %s is held by the peer; the internet path is checked on the active node", m.Wan.Name)}}
		}
		return []Finding{{Check: "mtu.internet", Level: Warn, Text: fmt.Sprintf("the WAN link %s is not present: the internet path is not probed (see mtu.link)", m.Wan.Name)}}
	}
	var out []Finding
	wan := host[m.Wan.Name].MTU
	probe := func(fam string, addrs []netip.Addr, hi int, tunnel bool, devName string) {
		answered := false
		var pending []Finding
		for _, a := range addrs {
			t := target{Label: a.String(), Addr: a, Hi: hi}
			r := e.sweep(ctx, t)
			check := "mtu.internet " + a.String()
			if r.Answered {
				answered = true
			}
			switch {
			case r.Err != "" || !r.Answered:
				pending = append(pending, sweepFinding(check, t, r, false)...)
			case r.Largest >= hi && tunnel:
				out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("IPv6 over the 6in4 tunnel %s: the largest DF packet is %d, the tunnel MTU: the tunnel configuration is right", devName, r.Largest)})
			case r.Largest >= hi:
				out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("%s path to the internet: the largest DF packet is %d, the whole link MTU of %s", fam, r.Largest, devName)})
			case tunnel:
				out = append(out, Finding{Check: check, Level: Defect, Alert: "AL-NET-3",
					Text: fmt.Sprintf("IPv6 over the 6in4 tunnel %s: the largest DF packet that gets through is %d, the tunnel MTU is %d: the tunnel's `mtu` is wrong, or ICMPv6 \"packet too big\" is filtered, or the path to the tunnel server carries less (check wan.ipv6.tunnel.mtu and the tunnel broker's MTU)", devName, r.Largest, hi)})
			default:
				out = append(out, Finding{Check: check, Level: Warn, Alert: "AL-NET-5",
					Text: fmt.Sprintf("%s path to the internet: the largest DF packet is %d, below the %d of %s: clients behind the box depend on path MTU discovery or an MSS clamp (R-DOC-4)", fam, r.Largest, hi, devName)})
			}
		}
		// a silent target is a finding only when no target of its family answered: one answer proves the path
		if !answered {
			out = append(out, pending...)
		} else {
			for _, f := range pending {
				f.Level = OK
				out = append(out, f)
			}
		}
	}
	if len(v4) > 0 {
		probe("IPv4", v4, wan, false, m.Wan.Name)
	}
	if len(v6) > 0 {
		switch {
		case m.Wan.IPv6 == nil:
			out = append(out, Finding{Check: "mtu.internet", Level: OK, Text: "no WAN IPv6 configured: the IPv6 targets are not probed"})
		case m.Wan.IPv6.Tunnel != nil:
			probe("IPv6", v6, host[m.Wan.TunnelName()].MTU, true, m.Wan.TunnelName())
		default:
			probe("IPv6", v6, wan, false, m.Wan.Name)
		}
	}
	return out
}

// DiagnoseMTU runs the MTU checks (R-DOC-1): the links, the clamp, then the sweeps when e.Probe is set.
func DiagnoseMTU(ctx context.Context, e *MTUEnv, m *model.Model) []Finding {
	if e == nil || e.Run == nil {
		return nil
	}
	host, err := e.readLinks(ctx, "")
	if err != nil {
		return []Finding{{Check: "mtu.link", Level: Warn, Text: "cannot read the kernel's links: " + err.Error()}}
	}
	nsLinks := map[string]map[string]kernelLink{}
	for _, ns := range m.Namespaces {
		l, err := e.readLinks(ctx, ns.Name)
		if err != nil {
			continue // the namespace is not up: the service checks say so
		}
		nsLinks[ns.Name] = l
	}
	out := checkLinkMTUs(m, host, nsLinks)
	out = append(out, checkClamp(ctx, e, m, host)...)
	if !e.Probe {
		return out
	}
	out = append(out, checkOwnPaths(ctx, e, ownTargets(ctx, e, m, host, nsLinks))...)
	if e.Internet {
		out = append(out, checkInternet(ctx, e, m, host)...)
	}
	return out
}
