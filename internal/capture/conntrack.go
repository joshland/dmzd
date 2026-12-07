// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// The conntrack lookup of a capture (R-AI-12 item 5): for the flows the capture saw, the entries the kernel holds, read-only (`conntrack -L` with a filter),
// so the answer can say whether the flow is translated, and how.

// Tuple is one direction of a conntrack entry.
type Tuple struct {
	Src     netip.Addr `json:"src"`
	Dst     netip.Addr `json:"dst"`
	SrcPort int        `json:"src_port,omitempty"`
	DstPort int        `json:"dst_port,omitempty"`
}

// ConntrackEntry is one line of `conntrack -L`.
type ConntrackEntry struct {
	Proto     string `json:"protocol"`
	State     string `json:"state,omitempty"`
	Timeout   int    `json:"timeout_seconds"`
	Original  Tuple  `json:"original"`
	Reply     Tuple  `json:"reply"`
	Unreplied bool   `json:"unreplied,omitempty"`
	Assured   bool   `json:"assured,omitempty"`
	NAT       string `json:"nat"` // "none", "snat to ADDR", "dnat to ADDR" or both
}

// MaxFlows is the number of distinct flows a capture looks up in conntrack.
const MaxFlows = 4

// ConntrackQueries returns, for the first MaxFlows distinct TCP and UDP flows of the capture (a flow is its endpoints, either direction), the argument
// vectors of the read-only lookups: `conntrack -L` with filters only, never another verb. A packet may be seen in the original direction, in the reply
// direction, or after a source translation, so each flow is asked three ways; the caller removes duplicate entries (DedupeConntrack).
func ConntrackQueries(pkts []Packet) [][]string {
	var out [][]string
	seen := map[flowKey]bool{}
	for _, p := range pkts {
		if p.Proto != "tcp" && p.Proto != "udp" {
			continue
		}
		k, _ := keyOf(p)
		if seen[k] {
			continue
		}
		if len(seen) >= MaxFlows {
			break
		}
		seen[k] = true
		fam := "ipv4"
		if p.Src.Unmap().Is6() {
			fam = "ipv6"
		}
		base := []string{"conntrack", "-L", "-f", fam, "-p", p.Proto}
		s, d := p.Src.Unmap().String(), p.Dst.Unmap().String()
		sp, dp := strconv.Itoa(p.SrcPort), strconv.Itoa(p.DstPort)
		join := func(x ...string) []string { return append(append([]string{}, base...), x...) }
		out = append(out,
			join("-s", s, "-d", d, "--sport", sp, "--dport", dp),                   // seen in the original direction
			join("-r", s, "-q", d, "--reply-port-src", sp, "--reply-port-dst", dp), // seen in the reply direction
			join("-d", d, "-q", s, "--dport", dp, "--reply-port-dst", sp))          // seen after the source was translated
	}
	return out
}

// ParseConntrack reads the lines of `conntrack -L` (the default output, or with the `ipv4 2` prefix of -o extended) into entries; lines that are not
// entries are skipped.
func ParseConntrack(out string) []ConntrackEntry {
	var res []ConntrackEntry
	for _, ln := range strings.Split(out, "\n") {
		if e, ok := parseConntrackLine(ln); ok {
			res = append(res, e)
		}
	}
	return res
}

func parseConntrackLine(ln string) (ConntrackEntry, bool) {
	f := strings.Fields(ln)
	if len(f) > 2 && (f[0] == "ipv4" || f[0] == "ipv6") {
		f = f[2:]
	}
	first := -1
	for i, t := range f {
		if strings.HasPrefix(t, "src=") {
			first = i
			break
		}
	}
	if first < 3 { // protocol, its number and the timeout come before the first tuple
		return ConntrackEntry{}, false
	}
	e := ConntrackEntry{Proto: f[0]}
	e.Timeout, _ = strconv.Atoi(f[2])
	if first > 3 {
		e.State = f[3]
	}
	var cur *Tuple
	n := 0
	for _, t := range f[first:] {
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			switch t {
			case "[UNREPLIED]":
				e.Unreplied = true
			case "[ASSURED]":
				e.Assured = true
			}
			continue
		}
		if k == "src" {
			switch n {
			case 0:
				cur = &e.Original
			case 1:
				cur = &e.Reply
			default:
				cur = nil
			}
			n++
		}
		if cur == nil {
			continue
		}
		switch k {
		case "src":
			cur.Src, _ = netip.ParseAddr(v)
		case "dst":
			cur.Dst, _ = netip.ParseAddr(v)
		case "sport":
			cur.SrcPort, _ = strconv.Atoi(v)
		case "dport":
			cur.DstPort, _ = strconv.Atoi(v)
		}
	}
	if n < 2 || !e.Original.Src.IsValid() || !e.Reply.Src.IsValid() {
		return ConntrackEntry{}, false
	}
	e.NAT = natOf(e)
	return e, true
}

// natOf says how the entry is translated: the reply tuple is the original one reversed, unless an address or port was rewritten.
func natOf(e ConntrackEntry) string {
	var parts []string
	if e.Reply.Dst != e.Original.Src || e.Reply.DstPort != e.Original.SrcPort {
		parts = append(parts, "snat to "+rewritten(e.Reply.Dst, e.Reply.DstPort, e.Original.Src, e.Original.SrcPort))
	}
	if e.Reply.Src != e.Original.Dst || e.Reply.SrcPort != e.Original.DstPort {
		parts = append(parts, "dnat to "+rewritten(e.Reply.Src, e.Reply.SrcPort, e.Original.Dst, e.Original.DstPort))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// rewritten prints the new address, with the port only when the port changed too.
func rewritten(a netip.Addr, port int, was netip.Addr, wasPort int) string {
	if port == wasPort {
		return a.String()
	}
	return tupleAddr(a, port)
}

func tupleAddr(a netip.Addr, port int) string {
	if port == 0 {
		return a.String()
	}
	return fmt.Sprintf("%s:%d", a, port)
}

// DedupeConntrack removes the entries that two of the three lookups both returned.
func DedupeConntrack(es []ConntrackEntry) []ConntrackEntry {
	seen := map[string]bool{}
	out := []ConntrackEntry{}
	for _, e := range es {
		k := fmt.Sprintf("%s|%v|%v", e.Proto, e.Original, e.Reply)
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}

func describeEntry(e ConntrackEntry) string {
	s := fmt.Sprintf("%s %s > %s", e.Proto, tupleAddr(e.Original.Src, e.Original.SrcPort), tupleAddr(e.Original.Dst, e.Original.DstPort))
	if e.State != "" {
		s += " " + e.State
	}
	return s + " nat: " + e.NAT
}

// conntrackFindings reads the entries of the captured flows. A private source towards a public destination with no translation at all is the entry of
// report-84 (it skipped NAT); an entry that is unreplied got no answer from the far end.
func conntrackFindings(es []ConntrackEntry) []Finding {
	var noNAT, unreplied []string
	for _, e := range es {
		if isPrivate(e.Original.Src) && !isPrivate(e.Original.Dst) && !e.Original.Dst.IsMulticast() && e.NAT == "none" {
			noNAT = append(noNAT, describeEntry(e))
		}
		if e.Unreplied {
			unreplied = append(unreplied, describeEntry(e))
		}
	}
	var out []Finding
	if len(noNAT) > 0 {
		out = append(out, Finding{ID: "conntrack-no-nat", Severity: "warn",
			Summary:  fmt.Sprintf("%d conntrack entr(ies) with a private source and a public destination are not translated", len(noNAT)),
			Evidence: capEvidence(noNAT),
			Hint: "The kernel's entry for the flow has no source NAT: the flow either skipped the NAT rule (an entry created before the rule existed, the case of report-84) or is routed " +
				"without NAT on purpose (a tunnel, a routed public range). `dmzctl doctor` checks the live table (R-NAT-10); `dmzctl conn nat-heal` deletes the entries that skipped NAT so the next packet is translated (R-NAT-9)."})
	}
	if len(unreplied) > 0 {
		out = append(out, Finding{ID: "conntrack-unreplied", Severity: "info",
			Summary:  fmt.Sprintf("%d conntrack entr(ies) are unreplied: the far end has not answered", len(unreplied)),
			Evidence: capEvidence(unreplied),
			Hint:     "The kernel saw the first packet and never a reply. Compare with the other side of the box (capture the WAN with direction out): if the packet leaves and nothing returns, the problem is upstream or at the far end; if it never leaves, see not-forwarded.",
		})
	}
	return out
}
