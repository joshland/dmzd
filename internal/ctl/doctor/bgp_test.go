// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"
)

const bgpExtra = `
routing:
  router_id: 10.20.0.2
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core, address: 10.20.0.31, asn: 64513, source: lan0}
      - {name: far, address: 192.0.2.9, asn: 64520, multihop: 3, connect_only: true}
`

func bgpFindings(t *testing.T, chain func() (string, error)) []Finding {
	t.Helper()
	f := newFixture(t, bgpExtra)
	var out []Finding
	for _, x := range Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame(), InputChain: chain}) {
		if strings.HasPrefix(x.Check, "routing.bgp-admit") {
			out = append(out, x)
		}
	}
	return out
}

// Q-RTG-2: gateway.yml can be edited by hand, so the doctor reads the LOADED firewall: a neighbor whose admit rule is there is ok, one without it is a defect with AL-RTG-2 (the
// one-legged session), a connect_only neighbor needs none, and a firewall that cannot be read is a warning.
func TestDiagnose_RRTG5_BGPAdmit(t *testing.T) {
	good := `chain input { iifname "lan0" ip saddr 10.20.0.31 tcp dport 179 accept comment "bgp core" }`
	got := bgpFindings(t, func() (string, error) { return good, nil })
	if len(got) != 2 || got[0].Level != OK || !strings.Contains(got[0].Text, "admitted on tcp 179 on lan0") || got[1].Level != OK || !strings.Contains(got[1].Text, "connect_only") {
		t.Errorf("rule present: %+v", got)
	}
	got = bgpFindings(t, func() (string, error) { return `chain input { iifname "lan0" tcp dport 22 accept }`, nil })
	if len(got) != 2 || got[0].Level != Defect || got[0].Alert != "AL-RTG-2" || !strings.Contains(got[0].Text, "one-legged") || !strings.Contains(got[0].Text, "dmzctl apply") {
		t.Errorf("rule missing: %+v", got)
	}
	if got[1].Level != OK {
		t.Errorf("connect_only needs no rule: %+v", got[1])
	}
	got = bgpFindings(t, func() (string, error) { return "", errors.New("exit status 1: Operation not permitted") })
	if len(got) != 1 || got[0].Level != Warn || !strings.Contains(got[0].Text, "cannot be read") {
		t.Errorf("unreadable: %+v", got)
	}
	if got := bgpFindings(t, nil); len(got) != 0 {
		t.Errorf("without the hook nothing is asked: %+v", got)
	}
}

// Without routing.bgp the check says nothing.
func TestDiagnose_RRTG5_BGPAdmitNotConfigured(t *testing.T) {
	f := newFixture(t, "")
	for _, x := range Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame(), InputChain: func() (string, error) { return "", nil }}) {
		if strings.HasPrefix(x.Check, "routing.bgp-admit") {
			t.Errorf("no BGP, no finding: %+v", x)
		}
	}
}

// Q-RTG-2: a gateway.yml edited by hand with a neighbor the firewall cannot admit is a config defect, and the doctor names that neighbor under its own check with AL-RTG-2 even
// when another error comes first.
func TestDiagnose_RRTG5_BGPAdmitInvalidConfig(t *testing.T) {
	f := newFixture(t, strings.Replace(bgpExtra, "{name: far, address: 192.0.2.9, asn: 64520, multihop: 3, connect_only: true}", "{name: far, address: 192.0.2.9, asn: 64520, multihop: 3}", 1))
	var cfg, bgp []Finding
	for _, x := range Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame(), InputChain: func() (string, error) { return "", nil }}) {
		switch {
		case x.Check == "config":
			cfg = append(cfg, x)
		case strings.HasPrefix(x.Check, "routing.bgp-admit"):
			bgp = append(bgp, x)
		}
	}
	if len(cfg) != 1 || cfg[0].Level != Defect {
		t.Errorf("the config is a defect: %+v", cfg)
	}
	if len(bgp) != 1 || bgp[0].Alert != "AL-RTG-2" || !strings.Contains(bgp[0].Text, "the firewall cannot admit this neighbor") || !strings.Contains(bgp[0].Text, "via") {
		t.Errorf("the neighbor is named on its own: %+v", bgp)
	}
}
