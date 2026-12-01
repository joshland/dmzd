// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"reflect"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLogging_RLOG13_Resolve: the typed Logging section carries the validated keys; absent means nil (no shipping).
func TestLogging_RLOG13_Resolve(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {match: {name: eth0}, address: 203.0.113.2/29, gateway: 203.0.113.1}\nlan: {match: {name: eth1}, address: 10.20.0.2/24, dhcp: {enabled: false}}\n"
	for _, tc := range []struct {
		name, extra string
		want        *Logging
	}{
		{"absent", "", nil},
		{"empty section", "logging: {}\n", nil},
		{"ram and storage", "logging:\n  journal: {ram: true}\n  storage: flash\n", &Logging{JournalRAM: true, Storage: "flash"}},
		{"url only", "logging:\n  ship: {loki: {url: 'http://l:3100'}}\n", &Logging{Loki: &LokiShip{URL: "http://l:3100"}}},
		{"all", "logging:\n  ship:\n    loki: {url: 'https://l', credentials_file: /etc/dmz/l.json, tenant: t1, labels: {site: a}, buffer_mb: 256}\n",
			&Logging{Loki: &LokiShip{URL: "https://l", CredentialsFile: "/etc/dmz/l.json", Tenant: "t1", Labels: map[string]string{"site": "a"}, BufferMB: 256}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(base + tc.extra))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(m.Logging, tc.want) {
				t.Errorf("Logging = %+v, want %+v", m.Logging, tc.want)
			}
		})
	}
}
