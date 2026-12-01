// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLogging_RLOG13_Validate: the `logging` section takes ship.loki, journal.ram and storage, refuses unknown keys and bad values (R-LOG-13).
func TestLogging_RLOG13_Validate(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {name: wan0, address: 203.0.113.2/29}\nlan: {name: lan0, address: 10.20.0.2/24}\n"
	loki := func(body string) string { return base + "logging:\n  ship:\n    loki: {" + body + "}\n" }
	for _, tc := range []struct{ name, yml, want string }{
		{"absent", base, ""},
		{"url only", loki("url: 'http://loki.example:3100'"), ""},
		{"everything", loki("url: 'https://loki.example', credentials_file: /etc/dmz/loki.json, tenant: fw-1, labels: {site: a, env_x: b}, buffer_mb: 512"), ""},
		{"buffer zero", loki("url: 'http://l:3100', buffer_mb: 0"), ""},
		{"ram and storage", base + "logging:\n  journal: {ram: true}\n  storage: flash\n", ""},
		{"no url", loki("tenant: x"), "logging.ship.loki.url: required"},
		{"ftp url", loki("url: 'ftp://l'"), "logging.ship.loki.url"},
		{"relative credentials", loki("url: 'http://l:3100', credentials_file: loki.json"), "logging.ship.loki.credentials_file: must be an absolute path"},
		{"tenant with space", loki("url: 'http://l:3100', tenant: 'a b'"), "logging.ship.loki.tenant"},
		{"empty tenant", loki("url: 'http://l:3100', tenant: ''"), "logging.ship.loki.tenant"},
		{"reserved label", loki("url: 'http://l:3100', labels: {node: x}"), "labels.node"},
		{"upper label", loki("url: 'http://l:3100', labels: {Site: x}"), "labels.Site"},
		{"label value with quote", loki("url: 'http://l:3100', labels: {site: 'a\"b'}"), "labels.site: value"},
		{"labels not a map", loki("url: 'http://l:3100', labels: [a]"), "logging.ship.loki.labels: must be a mapping"},
		{"buffer too small", loki("url: 'http://l:3100', buffer_mb: 100"), "logging.ship.loki.buffer_mb"},
		{"buffer too big", loki("url: 'http://l:3100', buffer_mb: 5000"), "logging.ship.loki.buffer_mb"},
		{"unknown loki key", loki("url: 'http://l:3100', token: x"), "logging.ship.loki.token: unknown key"},
		{"unknown ship key", base + "logging:\n  ship: {syslog: {}}\n", "logging.ship.syslog: unknown key"},
		{"unknown logging key", base + "logging:\n  level: debug\n", "logging.level: unknown key"},
		{"ram not a bool", base + "logging:\n  journal: {ram: 64M}\n", "logging.journal.ram: must be true or false"},
		{"unknown journal key", base + "logging:\n  journal: {size: 1}\n", "logging.journal.size: unknown key"},
		{"bad storage", base + "logging:\n  storage: tape\n", "logging.storage: must be one of auto, ssd, hdd, flash"},
		{"logging not a map", base + "logging: yes\n", "logging: must be a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range Validate(doc) {
				if strings.Contains(e, "logging") {
					got = append(got, e)
				}
			}
			joined := strings.Join(got, "; ")
			if tc.want == "" && joined != "" || !strings.Contains(joined, tc.want) {
				t.Errorf("want %q, got %q", tc.want, joined)
			}
		})
	}
}
