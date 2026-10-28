// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/policy"
)

// Differential test against the formula (R-VPN-22 to R-VPN-26): random policies on a small VPN, every access summary and a sample of
// explain queries through both. The access summary must agree exactly. Explain must agree exactly except where Q-FW-4 changes it, and each
// disagreement must be explained by one of the changed cases; policy.Evaluate (the port of the formula's evaluate) must always agree.

type pcase struct {
	YAML    string  `json:"yaml"`
	Queries []pquer `json:"queries"`
}

type pquer struct {
	Who   string `json:"who"`
	To    string `json:"to"`
	Proto string `json:"proto"`
	Port  int64  `json:"port"`
}

func pick(r *rand.Rand, l ...string) string { return l[r.Intn(len(l))] }

func genRule(r *rand.Rand, inbound bool, tunnels []string) string {
	action := pick(r, "permit", "permit", "deny")
	var tgt string
	if inbound {
		tgt = pick(r, append([]string{"lan", "10.20.0.0/25", "10.99.0.2", "10.99.1.0/24", "192.168.60.0/25", "192.168.61.0/24", "172.20.0.0/16"}, tunnels...)...)
	} else {
		tgt = pick(r, append([]string{"lan", "lan", "internet", "internet", "10.20.0.5", "10.20.0.0/25", "10.99.0.0/24", "10.99.1.2", "10.99.1.0/24", "10.98.0.0/24",
			"192.168.60.0/24", "192.168.61.128/25", "8.8.8.0/24", "10.0.0.0/8", "172.20.0.0/16", "10.20.1.0/24"}, tunnels...)...)
	}
	if inbound && tgt == "internet" {
		tgt = "lan"
	}
	key := "to"
	if inbound {
		key = "from"
	}
	s := fmt.Sprintf("{action: %s, %s: %s", action, key, tgt)
	switch r.Intn(5) {
	case 0:
		s += ", proto: icmp"
	case 1:
		s += ", proto: tcp"
	case 2:
		s += pick(r, ", proto: tcp, ports: [22]", ", proto: tcp, ports: [22, 443]", ", proto: udp, ports: [53]", ", proto: tcp, ports: [8000-8100, 22]")
	}
	return s + "}"
}

func genPolicy(r *rand.Rand, tunnels []string) string {
	var rules []string
	for i, n := 0, r.Intn(5); i < n; i++ {
		rules = append(rules, genRule(r, false, tunnels))
	}
	s := "{default: " + pick(r, "allow", "deny", "deny") + ", rules: [" + strings.Join(rules, ", ") + "]"
	if r.Intn(10) == 0 {
		s += ", internet_allow_private: true"
	}
	if r.Intn(2) == 0 {
		var in []string
		for i, n := 0, r.Intn(4); i < n; i++ {
			in = append(in, genRule(r, true, tunnels))
		}
		s += ", inbound: {default: " + pick(r, "allow", "deny", "deny") + ", rules: [" + strings.Join(in, ", ") + "]}"
	}
	if strings.Contains(s, "to: internet") && r.Intn(3) == 0 {
		s += ", egress_ip: 203.0.113.3"
	}
	return s + "}"
}

const genBase = `
hostname: fw
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, name: wan0, address: 203.0.113.2/29, secondary: [203.0.113.3/29], gateway: 203.0.113.1, dns: [9.9.9.9]}
lan: {match: {mac: "aa:bb:cc:dd:ee:02"}, name: lan0, address: 10.20.0.1/24, secondary: [10.20.1.1/24], dhcp: {enabled: false}}
vpn:
  shared:
    transit: 10.99.255.0/30
    tunnels:
      - name: ta
        listen_port: 51820
        address: 10.99.0.1/24
        client_isolation: %s
        policy: %s
        peers:
          - {name: a1, ip: 10.99.0.2, public_key: "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="}
          - {name: a2, ip: 10.99.0.3, public_key: "NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs=", policy: %s}
      - name: tb
        listen_port: 51821
        address: 10.99.1.1/24
        policy: %s
        peers:
          - {name: b1, ip: 10.99.1.2, public_key: "+QaGoZrRW1Vvfp45Aejx6bVGxr040UOwzrwnGCTgcAE=", policy: %s}
  other:
    transit: 10.99.255.4/30
    tunnels:
      - name: tc
        listen_port: 51822
        address: 10.98.0.1/24
        policy: %s
        peers:
          - {name: c1, ip: 10.98.0.2, public_key: "o1dZZCwxKRpaziAbbLT4725HKRrJnFia/1Y9E1ZpL9E="}
          - name: site
            ip: 10.98.0.4
            public_key: "K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA="
            remote_prefixes: [192.168.60.0/24, 192.168.61.0/24]
            policy: %s
  lab:
    tunnels:
      - name: td
        listen_port: 51823
        address: 10.97.0.1/24
        isolate: true
        transit: 10.97.255.0/30
        policy: %s
        peers:
          - {name: d1, ip: 10.97.0.2, public_key: "aNCgP71ARIm5h+fheuUXsrAlC+4OcZ0EONfkESn3Zgk="}
`

var dsts = []string{"10.20.0.5", "10.20.0.50", "10.20.0.200", "10.20.1.7", "10.99.0.2", "10.99.0.3", "10.99.0.1", "10.99.0.200", "10.99.1.2", "10.99.1.1", "10.99.1.77",
	"10.98.0.2", "10.98.0.4", "10.98.0.1", "192.168.60.9", "192.168.61.9", "192.168.61.200", "10.97.0.2", "10.97.0.1", "8.8.8.8", "8.8.8.9", "172.20.0.1", "100.64.1.1", "10.50.0.1"}

func genCase(r *rand.Rand) pcase {
	pol := func(others ...string) string {
		if r.Intn(3) == 0 {
			return "{default: deny}"
		}
		return genPolicy(r, others)
	}
	text := genBase
	// a policy may name the other, non-isolated tunnels only (the validator refuses the rest)
	args := []string{pick(r, "true", "false"), pol("tb", "tc"), pol("tb", "tc"), pol("ta", "tc"), pol("ta", "tc"), pol("ta", "tb"), pol("ta", "tb"), pol()}
	for _, a := range args {
		text = strings.Replace(text, "%s", a, 1)
	}
	c := pcase{YAML: text}
	who := []string{"a1", "a2", "b1", "c1", "site", "d1", "ta", "tb", "tc", "td"}
	for i := 0; i < 60; i++ {
		q := pquer{Who: who[r.Intn(len(who))], To: dsts[r.Intn(len(dsts))], Proto: pick(r, "tcp", "tcp", "udp", "icmp")}
		if q.Proto != "icmp" {
			q.Port = []int64{0, 22, 443, 53, 8050}[r.Intn(5)]
		}
		c.Queries = append(c.Queries, q)
	}
	return c
}

type pyExplain struct {
	Allowed  bool     `json:"allowed"`
	DstClass string   `json:"dst_class"`
	Notes    []string `json:"notes"`
	NAT      *string  `json:"nat"`
	Path     string   `json:"path"`
	Crash    string   `json:"crash"`
}

type pyOut struct {
	Valid   bool                          `json:"valid"`
	Explain []pyExplain                   `json:"explain"`
	Access  map[string]map[string]*string `json:"access"`
}

func sameDecision(d policy.Decision, py pyExplain) bool {
	nat := ""
	if py.NAT != nil {
		nat = *py.NAT
	}
	return d.Allowed == py.Allowed && d.DstClass == py.DstClass && d.NAT == nat && d.Path == py.Path && reflect.DeepEqual(append([]string{}, d.Notes...), append([]string{}, py.Notes...))
}

func inAnyNets(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// explained reports whether the difference between Go's explain and the formula's is one of the cases Q-FW-4 changes.
func explained(m *model.Model, src Source, dst netip.Addr, py pyExplain) bool {
	t := src.Tunnel
	cls := policy.Classify(m, dst)
	if strings.HasPrefix(cls, "tunnel:") && cls != "tunnel:"+t.Name {
		o := m.Tunnel(cls[7:])
		if m.NsOf(o) == m.NsOf(t) { // shared namespace drop
			return true
		}
		if !inAnyNets(o.Networks(), dst) { // R-VPN-26 case 2
			return true
		}
		for _, r := range src.policy().Rules { // R-VPN-26 case 1
			if r.Kind == "net" && r.Action == "permit" && r.Value.(netip.Prefix).Contains(dst) {
				return true
			}
		}
	}
	if py.Allowed && py.DstClass == "internet" && !src.policy().HasInternet() { // NAT only for a unit with an internet rule (R-VPN-21)
		return true
	}
	// a `permit <tunnel>` or `default allow` hand-over to a peer-less address (case 2) can also change the verdict of a later step
	return false
}

func TestDifferentialExplainAccess_RVPN22to26(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if err := exec.Command("python3", "-c", "import yaml").Run(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	formula, _ := filepath.Abs(filepath.Join("..", "..", "..", "dmz-formula"))
	if env := os.Getenv("FORMULA"); env != "" {
		formula = env
	}
	if _, err := os.Stat(filepath.Join(formula, "dmz", "policy.py")); err != nil {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	n := 300
	if testing.Short() {
		n = 60
	}
	r := rand.New(rand.NewSource(20261027))
	cases := make([]pcase, n)
	var in bytes.Buffer
	for i := range cases {
		cases[i] = genCase(r)
		b, _ := json.Marshal(cases[i])
		in.Write(append(b, '\n'))
	}
	cmd := exec.Command("python3", "-I", filepath.Join("testdata", "pyexplain.py"), formula)
	cmd.Stdin = &in
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pyexplain.py: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("%d results for %d cases", len(lines), n)
	}
	var valid, queries, same, changed, accessChecked, allowed int
	for i, c := range cases {
		var py pyOut
		if err := json.Unmarshal([]byte(lines[i]), &py); err != nil {
			t.Fatal(err)
		}
		doc, err := config.Parse([]byte(c.YAML))
		if err != nil {
			t.Fatal(err)
		}
		m, rerr := model.Resolve(doc)
		if (rerr == nil) != py.Valid {
			t.Fatalf("case %d: validity differs (go %v, python %v)\n%s", i, rerr, py.Valid, c.YAML)
		}
		if rerr != nil {
			continue
		}
		valid++
		for _, tun := range m.Tunnels() {
			for _, p := range tun.Peers {
				key := fmt.Sprintf("%s (%s)", p.Name, tun.Name)
				want := py.Access[key]
				got := AccessSummary(m, tun, p)
				nat := ""
				if want["nat_ip"] != nil {
					nat = *want["nat_ip"]
				}
				if got.LAN != *want["lan"] || got.Internet != *want["internet"] || got.Tunnels != *want["tunnels"] || got.NatIP != nat {
					t.Errorf("case %d access %s\n go     %+v\n python %v %v %v %v\n%s", i, key, got, *want["lan"], *want["internet"], *want["tunnels"], nat, c.YAML)
				}
				accessChecked++
			}
		}
		for j, q := range c.Queries {
			src, err := FindSource(m, q.Who)
			if err != nil {
				t.Fatal(err)
			}
			dst := netip.MustParseAddr(q.To)
			got, err := Explain(m, src, Query{To: dst, Proto: q.Proto, Port: q.Port})
			if err != nil {
				t.Fatal(err)
			}
			pe := py.Explain[j]
			queries++
			if pe.Crash != "" {
				t.Errorf("case %d: the formula crashed on %+v: %s", i, q, pe.Crash)
				continue
			}
			legacy := policy.Evaluate(m, src.Tunnel, src.Peer, dst, q.Proto, q.Port)
			if !sameDecision(legacy, pe) {
				t.Errorf("case %d %+v: policy.Evaluate disagrees with the formula\n go     %+v\n python %+v\n%s", i, q, legacy, pe, c.YAML)
			}
			if pe.Allowed {
				allowed++
			}
			if sameDecision(got.Decision, pe) {
				same++
			} else if explained(m, src, dst, pe) {
				changed++
			} else {
				t.Errorf("case %d %+v: explain differs from the formula in no case Q-FW-4 changes\n go     %s\n python %+v\n%s", i, q, got.Format(), pe, c.YAML)
			}
		}
	}
	t.Logf("%d valid configs, %d summaries, %d queries: %d identical, %d differ by Q-FW-4 (%d allowed in the formula)", valid, accessChecked, queries, same, changed, allowed)
	if valid < n/2 || queries < 1000 || same < 1000 {
		t.Errorf("the generator reaches too little: %d valid, %d queries, %d identical", valid, queries, same)
	}
}
