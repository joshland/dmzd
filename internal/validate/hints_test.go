// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"
)

const rnBase = `schema_version: 2
hostname: t
wan: {match: {mac: "02:00:00:00:00:01"}, name: wan0, address: dhcp}
lan:
  - match: {mac: "02:00:00:00:00:02"}
    name: lan0
    address: 10.76.2.2/24
    dhcp:
      enabled: true
      range: 10.76.2.100 - 10.76.2.230
REMOTE
firewall:
  lan_to_wan: allow
  port_forwards:
    - {proto: tcp, port: 443, to: 10.12.1.148}
`

// R-VAL-451, R-VAL-452: remote_networks written under dhcp (the field file, 2026-11-24) says where the key belongs, and the port-forward error
// that follows gets a hint naming what would make the target valid; at the zone level the file validates.
func TestRemoteNetworksPlaced_RVAL451_RVAL452(t *testing.T) {
	for _, tc := range []struct {
		name, remote string
		errs, hints  []string
	}{
		{"zone level", "    remote_networks: [10.12.1.0/24]", nil, nil},
		{"under dhcp", "      remote_networks: [10.12.1.0/24]", []string{
			"lan[0].dhcp.remote_networks: unknown key here: remote_networks is a key of the zone, one level up (beside address)",
			"firewall.port_forwards[0].to: 10.12.1.148 is outside the LAN 10.76.2.0/24",
		}, []string{"a port-forward target outside the LAN must be behind a static route (`routes`), a relay subnet (`lan[].dhcp.relay_subnets`) or a zone's `remote_networks` (`lan[].remote_networks`, beside `address`)"}},
		{"a key that is no zone's", "      bogus: 1", []string{"lan[0].dhcp.bogus: unknown key"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validateText(t, strings.Replace(rnBase, "REMOTE", tc.remote, 1))
			want := strings.Join(tc.errs, "; ")
			if tc.name == "a key that is no zone's" {
				if !strings.Contains(got, want) || strings.Contains(got, "one level up") {
					t.Errorf("errors %q", got)
				}
				return
			}
			if got != want {
				t.Errorf("errors\n got %q\nwant %q", got, want)
			}
			var errs []string
			if got != "" {
				errs = strings.Split(got, "; ")
			}
			if h := Hints(errs); strings.Join(h, "|") != strings.Join(tc.hints, "|") {
				t.Errorf("hints %q", h)
			}
		})
	}
}
