// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"errors"
	"strings"
	"testing"
)

// R-HA-31, Q-HA-19: a peer one pair protocol version away (either way) is inside the window, two or more away is refused with a message that says what to do.
func TestCheckWindow_RHA31(t *testing.T) {
	for _, c := range []struct {
		name        string
		local, peer int
		ok          bool
	}{
		{"same", 3, 3, true},
		{"peer one behind (N-1)", 3, 2, true},
		{"peer one ahead (this node is N-1)", 3, 4, true},
		{"a node that predates the protocol reads 0, this build is 1", 1, 0, true},
		{"peer two behind", 3, 1, false},
		{"peer two ahead", 3, 5, false},
		{"a legacy peer against a build two versions on", 2, 0, false},
	} {
		err := CheckWindow(c.local, c.peer)
		if (err == nil) != c.ok {
			t.Errorf("%s: CheckWindow(%d, %d) = %v", c.name, c.local, c.peer, err)
			continue
		}
		var se *SkewError
		if !c.ok && (!errors.As(err, &se) || !strings.Contains(err.Error(), "pair protocol skew") || !strings.Contains(err.Error(), "backup first")) {
			t.Errorf("%s: the refusal is not clear: %v", c.name, err)
		}
	}
}

// R-HA-31: different builds or different protocol versions are "versions differ"; a peer that reports no version differs.
func TestVersionsDiffer_RHA31(t *testing.T) {
	for _, c := range []struct {
		lv     string
		lp     int
		pv     string
		pp     int
		differ bool
	}{
		{"1.35.0", 1, "1.35.0", 1, false},
		{"1.35.1", 1, "1.35.0", 1, true},
		{"1.35.0", 2, "1.35.0", 1, true},
		{"1.35.0", 1, "", 0, true},
	} {
		if got := VersionsDiffer(c.lv, c.lp, c.pv, c.pp); got != c.differ {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}
