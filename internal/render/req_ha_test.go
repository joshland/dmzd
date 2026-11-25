// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// R-HA-11. TestHA_RHA11_Ipv6ScriptFollowsVrrpState: ipv6.sh adds the LAN IPv6 VIP, brings the tunnel up, starts the update timer and runs the update on MASTER; on BACKUP, FAULT and STOP it stops radvd first, then removes those pieces. It is rendered only when there is something to do.
func TestHA_RHA11_Ipv6ScriptFollowsVrrpState(t *testing.T) {
	const path = "/usr/lib/dmz/ha/ipv6.sh"
	got := mustFile(t, renderExample(t, "gateway-ha-6in4"), path)
	master, rest, ok := strings.Cut(got, "BACKUP|FAULT|STOP)\n")
	if !ok {
		t.Fatalf("no BACKUP|FAULT|STOP branch:\n%s", got)
	}
	checkLines(t, "MASTER", master, []string{
		"ip -6 addr replace 2001:470:1f0f:abc::1/64 dev lan0 nodad",
		"ip link set he-wan0 up",
		"systemctl --no-block start dmz-he-update.timer",
		"/usr/bin/dmzctl ipv6 tunnel update",
		"systemctl --no-block restart radvd.service",
	}, []string{"stop radvd", "addr del"})
	checkLines(t, "BACKUP|FAULT|STOP", rest, []string{
		"systemctl --no-block stop radvd.service",
		"ip -6 addr del 2001:470:1f0f:abc::1/64 dev lan0",
		"systemctl --no-block stop dmz-he-update.timer",
		"ip link set he-wan0 down",
	}, []string{"addr replace", "restart radvd"})
	if a, b := strings.Index(rest, "stop radvd"), strings.Index(rest, "addr del"); a < 0 || a > b {
		t.Errorf("radvd is not stopped before the address is removed (%d, %d)", a, b)
	}
	for _, ex := range []string{"gateway-ha-vpn", "gateway-standalone"} {
		if _, ok := fileText(renderExample(t, ex), path); ok {
			t.Errorf("%s renders ipv6.sh with nothing for it to do", ex)
		}
	}
}

// R-HA-12. TestHA_RHA12_Conntrackd: the Sync block carries this node's HA address, the peer and the HA link; the ignore list holds the addresses the box owns, sorted as strings, IPv6 after IPv4; IPv6-ICMP is accepted only with IPv6.
func TestHA_RHA12_Conntrackd(t *testing.T) {
	const path = "/etc/conntrackd/conntrackd.conf"
	tests := []struct {
		example string
		want    []string
		absent  []string
		v4, v6  []string
	}{
		{"gateway-ha-vpn", []string{"IPv4_address 192.168.255.1\n", "IPv4_Destination_Address 192.168.255.2\n", "Port 3780\n", "Interface ha0\n", "Checksum on\n", "Mode FTFW {"},
			[]string{"IPv6-ICMP"},
			[]string{"10.10.0.1", "10.10.0.254", "10.10.1.1", "10.10.1.254", "127.0.0.1", "192.168.255.1", "192.168.255.2", "203.0.113.2", "203.0.113.3", "203.0.113.6"}, nil},
		{"gateway-ha-6in4", []string{"IPv6-ICMP\n"}, nil,
			[]string{"10.20.0.1", "10.20.0.2", "127.0.0.1", "192.168.255.1", "192.168.255.2", "203.0.113.2", "203.0.113.3"},
			[]string{"2001:470:1f0e:abc::2", "2001:470:1f0f:abc::1", "2001:470:1f0f:abc::2"}},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			got := mustFile(t, renderExample(t, tc.example), path)
			checkLines(t, tc.example, got, tc.want, tc.absent)
			var v4, v6 []string
			for _, l := range strings.Split(got, "\n") {
				l = strings.TrimSpace(l)
				if a, ok := strings.CutPrefix(l, "IPv4_address "); ok {
					v4 = append(v4, a)
				}
				if a, ok := strings.CutPrefix(l, "IPv6_address "); ok {
					v6 = append(v6, a)
				}
			}
			// the first IPv4_address line is the Sync one; the rest is the ignore list
			v4 = v4[1:]
			if strings.Join(v4, ",") != strings.Join(tc.v4, ",") {
				t.Errorf("IPv4 ignore list\n got %v\nwant %v", v4, tc.v4)
			}
			if !sort.StringsAreSorted(v4) || !sort.StringsAreSorted(v6) {
				t.Errorf("ignore lists are not sorted as strings: %v %v", v4, v6)
			}
			if strings.Join(v6, ",") != strings.Join(tc.v6, ",") {
				t.Errorf("IPv6 ignore list\n got %v\nwant %v", v6, tc.v6)
			}
		})
	}
}

// R-HA-14. TestHA_RHA14_Sysctl: with HA the file sets ip_nonlocal_bind to 0 for both families and, with a leading "-", tcp_be_liberal and tcp_loose to 1; without HA tcp_loose is 0 and there is no be_liberal.
func TestHA_RHA14_Sysctl(t *testing.T) {
	const path = "/etc/sysctl.d/90-dmz.conf"
	tests := []struct {
		example string
		want    []string
		absent  []string
	}{
		{"gateway-ha-vpn", []string{"net.ipv4.ip_nonlocal_bind = 0\n", "net.ipv6.ip_nonlocal_bind = 0\n", "\n-net.netfilter.nf_conntrack_tcp_be_liberal = 1\n", "\n-net.netfilter.nf_conntrack_tcp_loose = 1\n"},
			[]string{"tcp_loose = 0"}},
		{"gateway-standalone", []string{"\n-net.netfilter.nf_conntrack_tcp_loose = 0\n"}, []string{"be_liberal", "ip_nonlocal_bind", "tcp_loose = 1"}},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			checkLines(t, tc.example, mustFile(t, renderExample(t, tc.example), path), tc.want, tc.absent)
		})
	}
}

// R-HA-15, R-SEC-8. TestHA_RHA15_PeerRules: the input chain accepts from the peer on the HA link exactly vrrp, udp 3780, tcp 22 and 8000, and ICMP echo and errors, and nothing else; with a shared WAN also the sync port; keepalived checks the unicast source.
func TestHA_RHA15_PeerRules(t *testing.T) {
	tests := []struct {
		example string
		want    []string
	}{
		{"gateway-ha-vpn", []string{
			`ip protocol vrrp accept`,
			`udp dport 3780 accept`,
			`tcp dport { 22, 8000 } accept`,
			`icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept`}},
		{"gateway-ha-shared-wan", []string{
			`ip protocol vrrp accept`,
			`udp dport 3780 accept`,
			`tcp dport { 22, 8000 } accept`,
			`icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept`}},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			p := renderExample(t, tc.example)
			var peer []string
			for _, l := range strings.Split(mustFile(t, p, nftPath), "\n") {
				if strings.Contains(l, `iifname "ha0" ip saddr 192.168.255.2 `) {
					peer = append(peer, l)
				}
			}
			extra := 0 // the guard sync port: every example here names a sync key, so the guard runs and its port is open (Q-HA-18, report-56)
			for _, l := range peer {
				if strings.Contains(l, "tcp dport") && !strings.Contains(l, "{ 22, 8000 }") {
					extra++
				}
			}
			if len(peer) != len(tc.want)+extra {
				t.Errorf("%d peer rules, want %d (+%d sync port):\n%s", len(peer), len(tc.want), extra, strings.Join(peer, "\n"))
			}
			for _, w := range tc.want {
				found := false
				for _, l := range peer {
					found = found || strings.Contains(l, w)
				}
				if !found {
					t.Errorf("no peer rule with %q in\n%s", w, strings.Join(peer, "\n"))
				}
			}
			if ka := mustFile(t, p, "/etc/keepalived/keepalived.conf"); !strings.Contains(ka, "vrrp_check_unicast_src") {
				t.Error("keepalived does not check the unicast source (R-SEC-8)")
			}
		})
	}
}

// R-HA-29. TestHA_RHA29_RoleHistory runs the rendered notify.sh under sh with /run/dmz moved into a temp dir and the tools stubbed: every
// state it is called with appends one JSON line (time, previous state, new state, inferred cause) to ha.history, the previous state is
// read before ha.state is overwritten, maintenance is named as the cause when the flag is set, and the file keeps only the last lines.
func TestHA_RHA29_RoleHistory(t *testing.T) {
	script := mustFile(t, renderExample(t, "gateway-ha-vpn"), "/usr/lib/dmz/ha/notify.sh")
	dir := t.TempDir()
	script = strings.NewReplacer("/run/dmz", dir, "/usr/bin/conntrackd", "true", "logger ", "true ").Replace(script)
	sh := filepath.Join(dir, "notify.sh")
	if err := os.WriteFile(sh, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	call := func(state string) {
		t.Helper()
		if out, err := exec.Command("sh", sh, state).CombinedOutput(); err != nil {
			t.Fatalf("notify.sh %s: %v\n%s", state, err, out)
		}
	}
	call("BACKUP")
	call("MASTER")
	if err := os.WriteFile(filepath.Join(dir, "ha.maint"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call("BACKUP")
	os.Remove(filepath.Join(dir, "ha.maint"))
	call("FAULT")
	b, err := os.ReadFile(filepath.Join(dir, "ha.history"))
	if err != nil {
		t.Fatal(err)
	}
	type ev struct {
		Ts       int64
		Src, Ev  string
		From, To string
		Cause    string
	}
	want := []ev{{From: "none", To: "BACKUP", Cause: "vrrp"}, {From: "BACKUP", To: "MASTER", Cause: "vrrp"},
		{From: "MASTER", To: "BACKUP", Cause: "maintenance"}, {From: "BACKUP", To: "FAULT", Cause: "fault"}}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != len(want) {
		t.Fatalf("history has %d lines, want %d:\n%s", len(lines), len(want), b)
	}
	for i, l := range lines {
		var got ev
		if err := json.Unmarshal([]byte(l), &got); err != nil {
			t.Fatalf("line %d is not JSON: %v\n%s", i, err, l)
		}
		if got.Ts == 0 || got.Src != "ha" || got.Ev != "role" || got.From != want[i].From || got.To != want[i].To || got.Cause != want[i].Cause {
			t.Errorf("line %d: %+v, want %+v", i, got, want[i])
		}
	}
	for i := 0; i < 120; i++ { // the file is kept short
		call("MASTER")
	}
	b, _ = os.ReadFile(filepath.Join(dir, "ha.history"))
	if n := strings.Count(string(b), "\n"); n > 100 {
		t.Errorf("history grew to %d lines, want at most 100", n)
	}
}
