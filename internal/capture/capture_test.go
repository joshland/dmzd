// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

var known = []string{"wan0", "lan0"}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func TestArgv_RAI12_TypedFieldsOnly(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want []string
	}{
		{"host and port", Spec{Interface: "wan0", Hosts: addrs("93.184.216.34"), Ports: []int{443}, Proto: "tcp", Direction: "out"},
			[]string{"tcpdump", "-nn", "-tt", "-l", "-p", "-i", "wan0", "-Q", "out", "-c", "100", "-s", "96", "--", "tcp and (host 93.184.216.34) and (port 443)"}},
		{"two hosts, defaults", Spec{Interface: "lan0", Hosts: addrs("10.0.0.5", "fd00::5")},
			[]string{"tcpdump", "-nn", "-tt", "-l", "-p", "-i", "lan0", "-Q", "inout", "-c", "100", "-s", "96", "--", "(host 10.0.0.5 or host fd00::5)"}},
		{"icmp with caps", Spec{Interface: "wan0", Hosts: addrs("1.1.1.1"), Proto: "icmp", MaxPackets: 500, MaxSeconds: 30, SnapLen: 128},
			[]string{"tcpdump", "-nn", "-tt", "-l", "-p", "-i", "wan0", "-Q", "inout", "-c", "500", "-s", "128", "--", "icmp and (host 1.1.1.1)"}},
		{"ports only", Spec{Interface: "wan0", Ports: []int{53, 123}, Proto: "udp", Direction: "both"},
			[]string{"tcpdump", "-nn", "-tt", "-l", "-p", "-i", "wan0", "-Q", "inout", "-c", "100", "-s", "96", "--", "udp and (port 53 or port 123)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.spec.Argv(known)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("argv\n got %q\nwant %q", got, tt.want)
			}
			for _, a := range got {
				if a == "-x" || a == "-X" || a == "-w" || a == "-q" {
					t.Errorf("forbidden flag %s", a)
				}
			}
		})
	}
}

func TestArgv_RAI12_Rejects(t *testing.T) {
	h := addrs("10.0.0.5")
	tests := []struct {
		name string
		spec Spec
		frag string
	}{
		{"unknown interface", Spec{Interface: "eth9", Hosts: h}, "interface"},
		{"interface injection", Spec{Interface: "wan0; rm -rf /", Hosts: h}, "interface"},
		{"interface with option look", Spec{Interface: "-w", Hosts: h}, "interface"},
		{"no target", Spec{Interface: "wan0"}, "at least a host or a port"},
		{"too many hosts", Spec{Interface: "wan0", Hosts: addrs("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5")}, "at most"},
		{"zero host", Spec{Interface: "wan0", Hosts: []netip.Addr{{}}}, "host"},
		{"unspecified host", Spec{Interface: "wan0", Hosts: addrs("0.0.0.0")}, "host"},
		{"multicast host", Spec{Interface: "wan0", Hosts: addrs("224.0.0.1")}, "host"},
		{"zoned host", Spec{Interface: "wan0", Hosts: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}}, "host"},
		{"port 0", Spec{Interface: "wan0", Ports: []int{0}}, "port"},
		{"port 70000", Spec{Interface: "wan0", Ports: []int{70000}}, "port"},
		{"five ports", Spec{Interface: "wan0", Ports: []int{1, 2, 3, 4, 5}}, "at most"},
		{"proto expression", Spec{Interface: "wan0", Hosts: h, Proto: "tcp or port 22"}, "protocol"},
		{"ports with icmp", Spec{Interface: "wan0", Ports: []int{1}, Proto: "icmp"}, "ports do not apply"},
		{"direction", Spec{Interface: "wan0", Hosts: h, Direction: "sideways"}, "direction"},
		{"packets over cap", Spec{Interface: "wan0", Hosts: h, MaxPackets: 501}, "max_packets"},
		{"negative packets", Spec{Interface: "wan0", Hosts: h, MaxPackets: -1}, "max_packets"},
		{"seconds over cap", Spec{Interface: "wan0", Hosts: h, MaxSeconds: 31}, "max_seconds"},
		{"snap over cap", Spec{Interface: "wan0", Hosts: h, SnapLen: 129}, "snap_len"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			argv, err := tt.spec.Argv(known)
			if err == nil {
				t.Fatalf("accepted: %q", argv)
			}
			if !strings.Contains(err.Error(), tt.frag) {
				t.Errorf("error %q lacks %q", err, tt.frag)
			}
		})
	}
}

func TestSpec_RAI12_Timeout(t *testing.T) {
	if got := (Spec{}).Timeout().Seconds(); got != DefaultSeconds+2 {
		t.Errorf("default timeout %v", got)
	}
	if got := (Spec{MaxSeconds: 30}).Timeout().Seconds(); got != 32 {
		t.Errorf("capped timeout %v", got)
	}
}

func TestParse_RAI12_Lines(t *testing.T) {
	tests := []struct {
		name string
		line string
		want Packet
		ok   bool
	}{
		{"tcp flags", "1700000000.123456 IP 10.0.0.5.51234 > 93.184.216.34.443: Flags [S], seq 1, win 64240, length 0",
			Packet{Time: 1700000000.123456, Proto: "tcp", Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("93.184.216.34"), SrcPort: 51234, DstPort: 443, Flags: "S"}, true},
		{"tcp reset", "1700000001.5 IP 93.184.216.34.443 > 10.0.0.5.51234: Flags [R.], seq 0, ack 2, win 0, length 0",
			Packet{Time: 1700000001.5, Proto: "tcp", Src: netip.MustParseAddr("93.184.216.34"), Dst: netip.MustParseAddr("10.0.0.5"), SrcPort: 443, DstPort: 51234, Flags: "R."}, true},
		{"tcp -q", "1700000000.1 IP 10.0.0.5.40000 > 1.1.1.1.80: tcp 120",
			Packet{Time: 1700000000.1, Proto: "tcp", Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("1.1.1.1"), SrcPort: 40000, DstPort: 80, Length: 120}, true},
		{"udp", "1700000000.1 IP 10.0.0.5.5353 > 1.1.1.1.53: UDP, length 40",
			Packet{Time: 1700000000.1, Proto: "udp", Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("1.1.1.1"), SrcPort: 5353, DstPort: 53, Length: 40}, true},
		{"icmp echo", "1700000000.1 IP 10.0.0.5 > 8.8.8.8: ICMP echo request, id 1, seq 1, length 64",
			Packet{Time: 1700000000.1, Proto: "icmp", Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("8.8.8.8"), Length: 64, ICMP: "echo request, id 1, seq 1, length 64"}, true},
		{"icmp unreachable", "1700000000.1 IP 8.8.8.8 > 10.0.0.5: ICMP 8.8.8.8 udp port 53 unreachable, length 76",
			Packet{Time: 1700000000.1, Proto: "icmp", Src: netip.MustParseAddr("8.8.8.8"), Dst: netip.MustParseAddr("10.0.0.5"), Length: 76, ICMP: "8.8.8.8 udp port 53 unreachable, length 76"}, true},
		{"ipv6 tcp", "1700000000.1 IP6 fd00::5.50000 > 2001:db8::1.443: Flags [S], seq 1, win 1, length 0",
			Packet{Time: 1700000000.1, Proto: "tcp", Src: netip.MustParseAddr("fd00::5"), Dst: netip.MustParseAddr("2001:db8::1"), SrcPort: 50000, DstPort: 443, Flags: "S"}, true},
		{"icmp6", "1700000000.1 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16",
			Packet{Time: 1700000000.1, Proto: "icmp6", Src: netip.MustParseAddr("fe80::1"), Dst: netip.MustParseAddr("ff02::2"), Length: 16, ICMP: "router solicitation, length 16"}, true},
		{"arp", "1700000000.1 ARP, Request who-has 10.0.0.1 tell 10.0.0.5, length 28", Packet{}, false},
		{"banner", "listening on wan0, link-type EN10MB (Ethernet), snapshot length 96 bytes", Packet{}, false},
		{"summary", "3 packets captured", Packet{}, false},
		{"bad time", "x IP 10.0.0.5.1 > 1.1.1.1.2: UDP, length 1", Packet{}, false},
		{"bad port", "1.0 IP 10.0.0.5.99999 > 1.1.1.1.2: UDP, length 1", Packet{}, false},
		{"empty", "", Packet{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseLine(tt.line, "wan0", "out")
			if ok != tt.ok {
				t.Fatalf("ok = %v", ok)
			}
			if !ok {
				return
			}
			tt.want.Iface, tt.want.Dir = "wan0", "out"
			if got != tt.want {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParse_RAI12_OutputLimit(t *testing.T) {
	in := "listening on wan0\n" +
		"1.0 IP 10.0.0.5.1 > 1.1.1.1.2: UDP, length 1\n" +
		"1.1 IP 10.0.0.5.1 > 1.1.1.1.2: UDP, length 1\n" +
		"1.2 IP 10.0.0.5.1 > 1.1.1.1.2: UDP, length 1\n" +
		"3 packets captured\n"
	if got := ParseOutput(strings.NewReader(in), "wan0", "", 2); len(got) != 2 {
		t.Errorf("limit 2 gave %d", len(got))
	}
	if got := ParseOutput(strings.NewReader(in), "wan0", "", 0); len(got) != 3 {
		t.Errorf("no limit gave %d", len(got))
	}
}

func pk(iface, dir, proto, src string, sp int, dst string, dp int, flags, icmp string) Packet {
	return Packet{Iface: iface, Dir: dir, Proto: proto, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SrcPort: sp, DstPort: dp, Flags: flags, ICMP: icmp}
}

var roles = map[string]Role{"wan0": WAN, "lan0": LAN}

func ids(f []Finding) []string {
	var out []string
	for _, x := range f {
		out = append(out, x.ID+":"+x.Severity)
	}
	return out
}

func TestAnalyse_RAI12_Findings(t *testing.T) {
	var storm []Packet
	for i := 0; i < RSTThreshold; i++ {
		storm = append(storm, pk("wan0", "in", "tcp", "1.1.1.1", 80, "203.0.113.2", 4000, "R.", ""),
			pk("wan0", "out", "tcp", "203.0.113.2", 4000, "1.1.1.1", 80, "S", ""))
	}
	tests := []struct {
		name string
		pkts []Packet
		want []string
		hint string
	}{
		{"private source out of the WAN (report-84)", []Packet{
			pk("wan0", "out", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", ""),
			pk("wan0", "in", "tcp", "93.184.216.34", 443, "203.0.113.2", 40000, "R.", ""),
		}, []string{"missing-nat:defect"}, "R-NAT-8"},
		{"cgnat and ula count as private", []Packet{
			pk("wan0", "out", "udp", "100.64.1.1", 1, "1.1.1.1", 53, "", ""),
			pk("wan0", "out", "udp", "fd00::5", 1, "2001:db8::1", 53, "", ""),
		}, []string{"missing-nat:defect"}, "dmzctl doctor"},
		{"direction unknown is a warning", []Packet{
			pk("wan0", "", "udp", "192.168.1.9", 1, "1.1.1.1", 53, "", ""),
		}, []string{"missing-nat:warn"}, "direction out"},
		{"private source arriving on the WAN is not missing NAT", []Packet{
			pk("wan0", "in", "udp", "10.1.1.1", 1, "203.0.113.2", 53, "", ""),
		}, nil, ""},
		{"translated source is fine", []Packet{
			pk("wan0", "out", "udp", "203.0.113.2", 1, "1.1.1.1", 53, "", ""),
			pk("wan0", "in", "udp", "1.1.1.1", 53, "203.0.113.2", 1, "", ""),
		}, nil, ""},
		{"dhcp and link-local never need NAT", []Packet{
			pk("wan0", "out", "udp", "0.0.0.0", 68, "255.255.255.255", 67, "", ""),
			pk("wan0", "out", "udp", "169.254.1.1", 1, "8.8.8.8", 53, "", ""),
		}, nil, ""},
		{"LAN in, nothing out on the WAN", []Packet{
			pk("lan0", "in", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", ""),
			pk("wan0", "out", "tcp", "203.0.113.2", 41000, "198.51.100.1", 80, "S", ""),
			pk("wan0", "in", "tcp", "198.51.100.1", 80, "203.0.113.2", 41000, "S.", ""),
		}, []string{"not-forwarded:warn"}, "ip route get"},
		{"LAN in and out on the WAN, destination matches", []Packet{
			pk("lan0", "in", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", ""),
			pk("wan0", "out", "tcp", "203.0.113.2", 40000, "93.184.216.34", 443, "S", ""),
			pk("wan0", "in", "tcp", "93.184.216.34", 443, "203.0.113.2", 40000, "S.", ""),
		}, nil, ""},
		{"LAN only capture cannot say not forwarded", []Packet{
			pk("lan0", "in", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", ""),
		}, nil, ""},
		{"out with no reply", []Packet{
			pk("wan0", "out", "tcp", "203.0.113.2", 40000, "93.184.216.34", 443, "S", ""),
			pk("wan0", "out", "tcp", "203.0.113.2", 40000, "93.184.216.34", 443, "S", ""),
		}, []string{"no-reply:info"}, "upstream"},
		{"one packet is not yet a finding", []Packet{
			pk("wan0", "out", "tcp", "203.0.113.2", 40000, "93.184.216.34", 443, "S", ""),
		}, nil, ""},
		{"reset storm", storm, []string{"rst-storm:warn"}, "Resets"},
		{"icmp unreachable", []Packet{
			pk("lan0", "out", "icmp", "10.0.0.1", 0, "10.0.0.5", 0, "", "10.0.0.1 udp port 53 unreachable, length 76"),
		}, []string{"icmp-unreachable:warn"}, "MTU"},
		{"echo is not unreachable", []Packet{
			pk("wan0", "out", "icmp", "203.0.113.2", 0, "8.8.8.8", 0, "", "echo request, id 1, seq 1, length 64"),
		}, nil, ""},
		{"serious first", []Packet{
			pk("wan0", "out", "icmp", "10.0.0.5", 0, "8.8.8.8", 0, "", "net 8.8.8.8 unreachable"),
		}, []string{"missing-nat:defect", "icmp-unreachable:warn"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Analyse(tt.pkts, roles)
			if g := ids(got); !reflect.DeepEqual(g, tt.want) {
				t.Fatalf("findings %v, want %v", g, tt.want)
			}
			if tt.hint != "" {
				all := ""
				for _, f := range got {
					all += f.Hint + "\n"
				}
				if !strings.Contains(all, tt.hint) {
					t.Errorf("no hint mentions %q:\n%s", tt.hint, all)
				}
			}
			for _, f := range got {
				if len(f.Evidence) == 0 || len(f.Evidence) > 3 {
					t.Errorf("%s: %d evidence lines", f.ID, len(f.Evidence))
				}
			}
		})
	}
}

func TestAnalyse_RAI12_UnknownInterfaceIsNeither(t *testing.T) {
	got := Analyse([]Packet{pk("tun0", "out", "udp", "10.0.0.5", 1, "1.1.1.1", 53, "", "")}, roles)
	if len(got) != 0 {
		t.Errorf("findings %v", ids(got))
	}
}
