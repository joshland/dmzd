// SPDX-License-Identifier: GPL-2.0-only

package change

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/fw"
)

// R-CLI-95: the positional forms add and remove forwards: one protocol, the tcp+udp pair (two entries), a range (to the same ports), a target
// port, a WAN address; the flag form still works; refusals change nothing.
func TestForwardPositional_RCLI95(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, example(t))
	run := func(argv ...string) (int, string) {
		rc, out, e := runIt(t, root, append([]string{"change", "forward"}, append(argv, "--no-apply")...)...)
		return rc, out + e
	}
	for _, tc := range []struct {
		name string
		argv []string
		want []string // lines expected in gateway.yml after
		fail string   // text of the refusal
	}{
		{"single with port", []string{"add", "tcp/8443", "10.10.0.20:443"}, []string{"port: 8443", "to: 10.10.0.20", "to_port: 443"}, ""},
		{"pair", []string{"add", "tcp+udp/53", "10.10.0.30"}, []string{"proto: udp", "port: 53"}, ""},
		{"range", []string{"add", "tcp/8000-8010", "10.10.0.40", "--wan-ip", "203.0.113.2"}, []string{"8000-8010", "wan_ip: 203.0.113.2"}, ""},
		{"range with target port", []string{"add", "tcp/9000-9010", "10.10.0.40:80"}, nil, "same ports"},
		{"exists", []string{"add", "tcp/443", "10.10.0.50"}, nil, "already forwarded"},
		{"bad spec", []string{"add", "443", "10.10.0.50"}, nil, "PROTO/PORT"},
		{"no host", []string{"add", "tcp/444"}, nil, "which host"},
		{"mixed", []string{"add", "tcp/445", "10.10.0.50", "--to", "10.10.0.51"}, nil, "not both"},
		{"flag form", []string{"add", "--proto", "udp", "--port", "5060", "--to", "10.10.0.10"}, []string{"port: 5060"}, ""},
		{"flag form incomplete", []string{"add", "--proto", "udp"}, nil, "say what to forward"},
		{"rm pair", []string{"rm", "tcp+udp/53"}, nil, ""},
		{"rm unknown", []string{"rm", "tcp/9"}, nil, "no forward"},
	} {
		rc, out := run(tc.argv...)
		if tc.fail != "" {
			if rc == 0 || !strings.Contains(out, tc.fail) {
				t.Errorf("%s: %d %s", tc.name, rc, out)
			}
			continue
		}
		if rc != 0 {
			t.Errorf("%s: %d %s", tc.name, rc, out)
			continue
		}
		b, _ := os.ReadFile(cfg)
		for _, w := range tc.want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s: %q not in gateway.yml", tc.name, w)
			}
		}
		if tc.name == "rm pair" && regexp.MustCompile(`(?m)^\s+port: 53$`).Match(b) {
			t.Errorf("rm pair left an entry:\n%s", b)
		}
	}
	if rc, out := run("rm", "tcp/443"); rc != 0 {
		t.Errorf("rm: %d %s", rc, out)
	}
	if rc, out := run("rm", "tcp/8000-8010"); rc != 0 {
		t.Errorf("rm range: %d %s", rc, out)
	}
	if b, _ := os.ReadFile(cfg); strings.Contains(string(b), "8000-8010") || regexp.MustCompile(`(?m)^\s+port: 443$`).Match(b) {
		t.Errorf("rm left entries:\n%s", b)
	}
}

func TestParseForwardSpec_RCLI95(t *testing.T) {
	for _, tc := range []struct {
		in    string
		n     int
		bad   bool
		isStr bool
	}{
		{"tcp/443", 1, false, false}, {"tcp+udp/53", 2, false, false}, {"udp/1000-2000", 1, false, true},
		{"tcp/2000-1000", 0, true, false}, {"tcp/0", 0, true, false}, {"tcp/70000", 0, true, false}, {"icmp/1", 0, true, false}, {"tcp", 0, true, false},
	} {
		s, err := fw.ParseForwardSpec(tc.in)
		if (err != nil) != tc.bad || (!tc.bad && len(s.Protos) != tc.n) {
			t.Errorf("%s: %v %v", tc.in, s, err)
		}
		if _, ok := s.Port.(string); ok != tc.isStr && !tc.bad {
			t.Errorf("%s: range = %v", tc.in, ok)
		}
	}
}
