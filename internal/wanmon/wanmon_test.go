// SPDX-License-Identifier: GPL-2.0-only

package wanmon

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func load(t *testing.T, doc string) any {
	t.Helper()
	d, err := config.Parse([]byte("m:\n" + doc))
	if err != nil {
		t.Fatal(err)
	}
	v, _ := d.(*config.Map).Get("m")
	return v
}

// R-ALERT-14: the section decodes with its defaults, and off means nil.
func TestDecode_RALERT14(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		want      *Config
		err       string
	}{
		{"off by default", "  targets: [public]\n", nil, ""},
		{"enabled defaults", "  enabled: true\n", &Config{Targets: []string{"gateway"}, Interval: 5 * time.Second, DownAfter: time.Minute}, ""},
		{"explicit", "  enabled: true\n  targets: [gateway, dhcp_dns, public, 192.0.2.7]\n  interval: 10s\n  down_after: 2m\n",
			&Config{Targets: []string{"gateway", "dhcp_dns", "public", "192.0.2.7"}, Interval: 10 * time.Second, DownAfter: 2 * time.Minute}, ""},
		{"unknown key", "  enabled: true\n  mode: x\n", nil, "unknown key"},
		{"bad target", "  enabled: true\n  targets: [example.org]\n", nil, "not gateway"},
		{"loopback", "  enabled: true\n  targets: [127.0.0.1]\n", nil, "not gateway"},
		{"duplicate", "  enabled: true\n  targets: [public, public]\n", nil, "twice"},
		{"empty list", "  enabled: true\n  targets: []\n", nil, "1 to 8"},
		{"interval too small", "  enabled: true\n  interval: 1s\n", nil, "interval"},
		{"down_after below twice the interval", "  enabled: true\n  interval: 30s\n  down_after: 40s\n", nil, "twice the interval"},
		{"enabled not a bool", "  enabled: yes please\n", nil, "true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, errs := Decode(load(t, tc.doc))
			if tc.err != "" {
				if len(errs) == 0 || !strings.Contains(strings.Join(errs, "|"), tc.err) {
					t.Fatalf("errs %v, want one with %q", errs, tc.err)
				}
				return
			}
			if len(errs) != 0 || !reflect.DeepEqual(c, tc.want) {
				t.Errorf("got %+v %v, want %+v", c, errs, tc.want)
			}
		})
	}
}
