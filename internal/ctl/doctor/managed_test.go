// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

func TestDoctor_RCLI57_WarnsOfAReleasedBox(t *testing.T) {
	f := newFixture(t, tunnels)
	for _, x := range Diagnose(Env{Root: f.root, ConfigPath: f.cfg}) {
		if x.Check == "managed.released" {
			t.Fatalf("a box never released raised %+v", x)
		}
	}
	_ = managed.Write(f.root, time.Now())
	if err := managed.Release(f.root, time.Date(2026, 11, 22, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	x := find(t, Diagnose(Env{Root: f.root, ConfigPath: f.cfg}), "managed.released")
	if x.Level != Warn || !strings.Contains(x.Text, "2026-11-22") {
		t.Errorf("%+v", x)
	}
}
