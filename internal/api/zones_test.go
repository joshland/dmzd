// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"os"
	"strings"
	"testing"
)

const zoneDocA = `lan:
  match: {mac: "aa:bb:cc:dd:ee:02"}
  name: lan0
  address: 10.10.0.2/24
  domain: lan.example.net
  dhcp:
    enabled: true
    range: 10.10.0.100 - 10.10.0.253
    reservations:
      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.10.0.20}
  dns:
    enabled: true
`

// Q-HA-11: CompareZones sees every shared key and ignores the node's own.
func TestCompareZones_QHA11(t *testing.T) {
	cases := []struct {
		name string
		b    string
		want []string // "zone/key" of each difference
	}{
		{"equal", zoneDocA, nil},
		{"node-own keys differ", strings.NewReplacer("10.10.0.2/24", "10.10.0.3/24", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:09").Replace(zoneDocA), nil},
		{"one reservation differs", strings.Replace(zoneDocA, "10.10.0.20", "10.10.0.21", 1), []string{"lan0/dhcp"}},
		{"domain differs", strings.Replace(zoneDocA, "lan.example.net", "other.net", 1), []string{"lan0/domain"}},
		{"register_leases differs", strings.Replace(zoneDocA, "dns:\n    enabled: true", "dns:\n    enabled: true\n    register_leases: true", 1), []string{"lan0/dns"}},
		{"ipv6 ra differs, address does not", zoneDocA + "  ipv6:\n    address: 2001:db8::1/64\n    ra: {mode: managed}\n", []string{"lan0/ipv6.ra"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := CompareZones([]byte(zoneDocA), []byte(c.b))
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, d := range got {
				names = append(names, d.Zone+"/"+d.Key)
			}
			if strings.Join(names, ",") != strings.Join(c.want, ",") {
				t.Errorf("got %v, want %v", names, c.want)
			}
		})
	}
	d, _ := CompareZones([]byte(zoneDocA), []byte("lan: []\n"))
	if len(d) != 1 || d[0].Key != "" || d[0].A != "present" {
		t.Errorf("a zone on one side only is reported as a whole: %+v", d)
	}
}

// Q-HA-11: the push carries a reservation to the peer and keeps the peer's own address; the diff is in the result and the status.
func TestPush_QHA11_ZoneKeysTravel(t *testing.T) {
	a, _, bCfg := twoNodes(t)
	ctx := context.Background()
	edit(t, a.ConfigPath, "10.10.0.20", "10.10.0.21")
	edit(t, a.ConfigPath, "address: 10.10.0.1/24", "address: 10.10.0.2/24") // node-own: must not travel

	st, err := a.SyncStatus(ctx)
	if err != nil || st.InSync || len(st.ZoneDiff) != 1 || st.ZoneDiff[0].Key != "dhcp" {
		t.Fatalf("status should show one dhcp difference: %+v %v", st, err)
	}
	res, err := a.Push(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ZoneDiff) != 1 || res.ZoneDiff[0].Zone != "lan0" {
		t.Errorf("push result lacks the zone diff: %+v", res.ZoneDiff)
	}
	got, _ := os.ReadFile(bCfg)
	if !strings.Contains(string(got), "10.10.0.21") || !strings.Contains(string(got), "10.10.0.1/24") || strings.Contains(string(got), "10.10.0.2/24") {
		t.Errorf("reservation must arrive, the peer's address must stay:\n%s", got)
	}
	if d, _ := CompareZones(mustRead(t, a.ConfigPath), got); len(d) != 0 {
		t.Errorf("after the push the zones are equal: %+v", d)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
