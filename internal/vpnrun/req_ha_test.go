// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"strings"
	"testing"
)

// R-HA-9, Q-HA-6. TestHAGate_RHA9_QHA6: a peer marked ha_gated is configured only while the VRRP state file says MASTER; a peer without
// the mark (a road warrior) is always configured.
func TestHAGate_RHA9_QHA6(t *testing.T) {
	gated := strings.Replace(stateJSON, `"endpoint":"1.2.3.4:51820","keepalive":25}`,
		`"endpoint":"1.2.3.4:51820","keepalive":25,"ha_gated":true},{"name":"rw","public_key":"RWPUB","allowed_ips":["10.8.0.3/32"],"endpoint":null,"keepalive":null}`, 1)
	gated = strings.Replace(gated, `"nft_file"`, `"ha_state_file":"/run/dmz/ha.state","nft_file"`, 1)
	tests := []struct {
		name  string
		state *string // the content of the VRRP state file, nil = missing
		site  bool
	}{
		{"master", ptr("MASTER\n"), true},
		{"backup", ptr("BACKUP\n"), false},
		{"fault", ptr("FAULT\n"), false},
		{"stop", ptr("STOP\n"), false},
		{"no state file yet", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.files["/etc/dmz/vpn/hq.json"] = gated
			if tc.state != nil {
				f.files["/run/dmz/ha.state"] = *tc.state
			}
			s, err := LoadState(f, "/etc/dmz/vpn", "hq")
			if err != nil {
				t.Fatal(err)
			}
			conf, err := New(s, f).wgConf(&s.Tunnels[0])
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(conf, "PublicKey = PUB\n"); got != tc.site {
				t.Errorf("site peer configured = %v, want %v\n%s", got, tc.site, conf)
			}
			if !strings.Contains(conf, "PublicKey = RWPUB") {
				t.Errorf("the ungated peer is missing\n%s", conf)
			}
		})
	}
	t.Run("no gate in the state", func(t *testing.T) {
		f := newFake() // the formula's state: no ha_state_file, no ha_gated
		s, _ := LoadState(f, "/etc/dmz/vpn", "hq")
		conf, _ := New(s, f).wgConf(&s.Tunnels[0])
		if !strings.Contains(conf, "PublicKey = PUB\n") {
			t.Errorf("peer dropped without a gate\n%s", conf)
		}
	})
}

func ptr(s string) *string { return &s }
