// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"reflect"
	"strings"
	"testing"
)

// TestConntrack_RAI12_Queries: the lookup is `conntrack -L` with filters and nothing else, three questions per flow (original, reply, translated), at most
// MaxFlows flows, a flow once however many packets and in whichever direction, IPv6 asked as ipv6, and no ICMP or other packet is looked up.
func TestConntrack_RAI12_Queries(t *testing.T) {
	pkts := []Packet{
		pk("lan0", "in", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", ""),
		pk("wan0", "in", "tcp", "93.184.216.34", 443, "10.0.0.5", 40000, "S.", ""), // the same flow, the other way
		pk("lan0", "in", "icmp", "10.0.0.5", 0, "8.8.8.8", 0, "", "echo request"),
	}
	qs := ConntrackQueries(pkts)
	if len(qs) != 3 {
		t.Fatalf("%d queries: %v", len(qs), qs)
	}
	want := []string{"conntrack", "-L", "-f", "ipv4", "-p", "tcp", "-s", "10.0.0.5", "-d", "93.184.216.34", "--sport", "40000", "--dport", "443"}
	if !reflect.DeepEqual(qs[0], want) {
		t.Errorf("original: %q", qs[0])
	}
	for _, q := range qs {
		if q[0] != "conntrack" || q[1] != "-L" {
			t.Errorf("not a read-only list: %q", q)
		}
		for _, a := range q {
			if a == "-D" || a == "-F" || a == "-U" || a == "-I" || a == "-E" {
				t.Errorf("a verb that changes or streams: %q", q)
			}
		}
	}
	var many []Packet
	for i := 0; i < 9; i++ {
		many = append(many, pk("lan0", "in", "udp", "10.0.0.5", 1000+i, "1.1.1.1", 53, "", ""))
	}
	if n := len(ConntrackQueries(many)); n != 3*MaxFlows {
		t.Errorf("%d queries for 9 flows, want %d", n, 3*MaxFlows)
	}
	if q := ConntrackQueries([]Packet{pk("lan0", "in", "tcp", "fd00::5", 1, "2001:db8::1", 443, "S", "")}); q[0][3] != "ipv6" {
		t.Errorf("ipv6: %q", q[0])
	}
}

const ctSNAT = "tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=93.184.216.34 sport=40000 dport=443 src=93.184.216.34 dst=203.0.113.2 sport=443 dport=40000 [ASSURED] mark=0 use=1\n"
const ctPlain = "udp      17 25 src=10.0.0.5 dst=1.1.1.1 sport=5000 dport=53 [UNREPLIED] src=1.1.1.1 dst=10.0.0.5 sport=53 dport=5000 mark=0 use=1\n"
const ctDNAT = "ipv4     2 tcp      6 100 SYN_RECV src=198.51.100.7 dst=203.0.113.2 sport=50000 dport=8080 src=10.0.0.5 dst=198.51.100.7 sport=80 dport=50000 mark=0 use=1\n"

func TestConntrack_RAI12_Parse(t *testing.T) {
	es := ParseConntrack(ctSNAT + "conntrack v1.4.8 (conntrack-tools): 1 flow entries have been shown.\n" + ctPlain + ctDNAT)
	if len(es) != 3 {
		t.Fatalf("%d entries: %+v", len(es), es)
	}
	for i, w := range []struct {
		proto, state, nat  string
		unreplied, assured bool
		timeout            int
	}{
		{"tcp", "ESTABLISHED", "snat to 203.0.113.2", false, true, 431999},
		{"udp", "", "none", true, false, 25},
		{"tcp", "SYN_RECV", "dnat to 10.0.0.5:80", false, false, 100},
	} {
		e := es[i]
		if e.Proto != w.proto || e.State != w.state || e.NAT != w.nat || e.Unreplied != w.unreplied || e.Assured != w.assured || e.Timeout != w.timeout {
			t.Errorf("entry %d: %+v, want %+v", i, e, w)
		}
	}
	if es[0].Original.SrcPort != 40000 || es[0].Reply.Dst.String() != "203.0.113.2" {
		t.Errorf("tuples: %+v", es[0])
	}
	if n := len(DedupeConntrack(append(es, es...))); n != 3 {
		t.Errorf("dedupe: %d", n)
	}
	if got := ParseConntrack("garbage\n\n"); len(got) != 0 {
		t.Errorf("garbage gave %v", got)
	}
}

// TestAnalyse_RAI12_ConntrackFindings: an entry with a private source to a public destination and no translation is the entry of report-84 (the hint names
// R-NAT-9, R-NAT-10, nat-heal); a translated entry says nothing; an unreplied entry is an info finding.
func TestAnalyse_RAI12_ConntrackFindings(t *testing.T) {
	noNAT := "tcp 6 300 ESTABLISHED src=10.0.0.5 dst=93.184.216.34 sport=40000 dport=443 src=93.184.216.34 dst=10.0.0.5 sport=443 dport=40000 mark=0 use=1\n"
	for _, tt := range []struct {
		name string
		out  string
		want []string
		hint string
	}{
		{"not translated", noNAT, []string{"conntrack-no-nat:warn"}, "nat-heal"},
		{"translated", ctSNAT, nil, ""},
		{"unreplied", ctPlain, []string{"conntrack-no-nat:warn", "conntrack-unreplied:info"}, "not-forwarded"},
		{"port forward is not a leak", ctDNAT, nil, ""},
		{"private to private without NAT", strings.ReplaceAll(noNAT, "93.184.216.34", "10.9.0.9"), nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := AnalyseCtx(nil, Context{Roles: roles, Conntrack: ParseConntrack(tt.out)})
			if g := ids(got); !reflect.DeepEqual(g, tt.want) {
				t.Fatalf("findings %v, want %v", g, tt.want)
			}
			all := ""
			for _, f := range got {
				all += f.Hint
			}
			if !strings.Contains(all, tt.hint) {
				t.Errorf("hint lacks %q: %s", tt.hint, all)
			}
		})
	}
}
