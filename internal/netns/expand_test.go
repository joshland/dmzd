// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/fwedit"
)

// TestNetns_RFW58_ExpandedPresetsAcceptTheSameFlows loads the standalone example in schema 2 with two local_ports entries and the default
// lan_to_local, probes the box from the LAN and the WAN, expands local_ports and lan_to_local (dns) into rules (R-FW-58), loads the result and
// probes the same flows: every probe has the same outcome.
func TestNetns_RFW58_ExpandedPresetsAcceptTheSameFlows(t *testing.T) {
	l := newLab(t)
	wan := l.wire(isp("10.10.0.0/24 via 203.0.113.2"))
	lan := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24", "10.10.0.10/24"}, via: "10.10.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  local_ports:
    - {proto: tcp, port: 8080, from: [10.10.0.10/32], comment: dash}
    - {proto: udp, port: 5000-5010}
`, 1) + "schema_version: 2\n"
	for _, s := range []string{"tcp 0.0.0.0:53", "udp 0.0.0.0:53", "tcp 0.0.0.0:8080", "udp 0.0.0.0:5005", "udp 0.0.0.0:5011", "tcp 0.0.0.0:9000"} {
		p, a, _ := strings.Cut(s, " ")
		l.serve(l.router, p, a)
	}
	type flow struct{ ns, proto, src, dst string }
	flows := []flow{
		{lan, "tcp", "10.10.0.50", "10.10.0.1:53"}, {lan, "udp", "10.10.0.50", "10.10.0.1:53"},
		{lan, "tcp", "10.10.0.10", "10.10.0.1:8080"}, {lan, "tcp", "10.10.0.50", "10.10.0.1:8080"},
		{lan, "udp", "10.10.0.50", "10.10.0.1:5005"}, {lan, "udp", "10.10.0.50", "10.10.0.1:5011"},
		{lan, "tcp", "10.10.0.50", "10.10.0.1:9000"},
		{wan, "tcp", "203.0.113.1", "203.0.113.2:53"}, {wan, "udp", "203.0.113.1", "203.0.113.2:53"},
		{wan, "tcp", "203.0.113.1", "203.0.113.2:8080"}, {wan, "udp", "203.0.113.1", "203.0.113.2:5005"},
	}
	probe := func() []bool {
		var out []bool
		for _, f := range flows {
			_, err := l.probe(f.ns, f.proto, f.src, f.dst)
			out = append(out, err == nil)
		}
		return out
	}
	l.loadDoc(doc, "presets")
	before := probe()
	// the control: the presets accept dns and the local ports from the LAN, nothing from the WAN, and not tcp/8080 from 10.10.0.50
	if want := []bool{true, true, true, false, true, false, false, false, false, false, false}; !equal(before, want) {
		t.Fatalf("with the presets: %v, want %v", before, want)
	}
	v, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	cfg := v.(*config.Map)
	for _, key := range []string{"local_ports", "lan_to_local"} {
		if _, err := fwedit.Expand(cfg, key, ""); err != nil {
			t.Fatal(err)
		}
	}
	text, err := cli.Dump(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "\n  local_ports:") || !strings.Contains(text, "id: dns-lan0") {
		t.Fatalf("not expanded:\n%s", text)
	}
	l.in(l.router, "nft", "flush", "ruleset")
	l.loadDoc(text, "rules")
	after := probe()
	for i, f := range flows {
		if before[i] != after[i] {
			t.Errorf("%s %s -> %s: accepted %v with the presets, %v with the rules", f.proto, f.src, f.dst, before[i], after[i])
		}
	}
}

func equal(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
