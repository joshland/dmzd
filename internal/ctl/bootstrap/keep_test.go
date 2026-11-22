// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"reflect"
	"testing"
)

// R-CLI-68: bootstrap passes every --keep UNIT (and --rename-links) to the takeover it runs.
func TestBootstrap_RCLI68_KeepPassesToTheTakeover(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rename bool
		keep   []string
		want   []string
	}{
		{"none", false, nil, []string{"-c", "/c.yml", "host", "takeover", "--window", "10"}},
		{"one", false, []string{"ntpd.service"}, []string{"-c", "/c.yml", "host", "takeover", "--window", "10", "--keep", "ntpd.service"}},
		{"two and rename", true, []string{"a.service", "b.service"}, []string{"-c", "/c.yml", "host", "takeover", "--window", "10", "--rename-links", "--keep", "a.service", "--keep", "b.service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := takeoverArgs("/c.yml", "10", tc.rename, tc.keep); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v want %v", got, tc.want)
			}
		})
	}
}

// R-CLI-68: the flag is repeatable and accepted by `dmzctl bootstrap`.
func TestBootstrap_RCLI68_KeepFlagIsAccepted(t *testing.T) {
	n := primaryNode(t)
	if rc := n.ctl("", "--dry-run", "--keep", "a.service", "--keep", "b.service"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
}
