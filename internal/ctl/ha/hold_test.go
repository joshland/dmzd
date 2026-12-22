// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
)

const holdRel = "var/lib/dmz/ha/hold"

// R-HA-59 (Q-HA-60): the hold is a file on disk (so a reboot keeps it), set by dmzctl on a node with or without HA, shown in ha status, and released
// only with this node's host name typed (or --yes).
func TestHold_RHA59_OnSurvivesAndOffNeedsTheHostName(t *testing.T) {
	for _, tc := range []struct {
		name, stdin string
		released    bool
	}{
		{"host name", "fw-a\n", true},
		{"wrong name", "fw-b\n", false},
		{"yes", "y\n", false},
		{"eof", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "gateway-ha-shared-wan.yml")
			if rc := e.ctl("hold", "on"); rc != 0 {
				t.Fatalf("on: rc %d %s", rc, e.err)
			}
			file := filepath.Join(e.root, holdRel)
			if b, _ := os.ReadFile(file); string(b) != "1\n" {
				t.Fatalf("the file keepalived tracks holds %q, want 1", b)
			}
			e.out.Reset()
			e.ctl("status")
			if !strings.Contains(e.out.String(), "hold         ON") {
				t.Errorf("ha status does not show the hold:\n%s", e.out)
			}
			e.stdin = tc.stdin
			rc := e.ctl("hold", "off")
			if (rc == 0) != tc.released || holdflag.On(file) == tc.released {
				t.Fatalf("rc %d, held %v\n%s%s", rc, holdflag.On(file), e.out, e.err)
			}
			if tc.released != strings.Contains(e.read("var/lib/dmz/ha/pair.log"), "hold off") {
				t.Errorf("log %q", e.read("var/lib/dmz/ha/pair.log"))
			}
		})
	}
	// before a pair exists: a standalone node (a node migrated beside the old pair) can be held too
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("hold", "on"); rc != 0 || !holdflag.On(filepath.Join(e.root, holdRel)) {
		t.Errorf("hold on a node without HA: rc %d %s", rc, e.err)
	}
	if rc := e.ctl("hold", "off", "--yes"); rc != 0 || holdflag.On(filepath.Join(e.root, holdRel)) {
		t.Errorf("off --yes: rc %d %s", rc, e.err)
	}
}

// R-HA-59: a hold that cannot be read must not release itself.
func TestHold_RHA59_DamagedFileCountsAsHeld(t *testing.T) {
	d := t.TempDir()
	for _, tc := range []struct {
		content string
		held    bool
	}{{"", false}, {"0\n", false}, {"1\n", true}, {"yes\n", true}, {"2", true}} {
		p := filepath.Join(d, "hold")
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if holdflag.On(p) != tc.held {
			t.Errorf("%q: held %v, want %v", tc.content, !tc.held, tc.held)
		}
	}
	if holdflag.On(filepath.Join(d, "absent")) {
		t.Error("no file must mean not held")
	}
}
