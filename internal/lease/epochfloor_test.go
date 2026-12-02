// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEpochFloor_RSW29_FileOnlyWrittenWhenItRises(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ha", "witness-epoch")
	if f, err := LoadEpochFloor(p); err != nil || f != 0 {
		t.Fatalf("missing file: %d %v", f, err)
	}
	steps := []struct {
		epoch uint64
		want  bool
		floor uint64
	}{{3, true, 3}, {3, false, 3}, {2, false, 3}, {8, true, 8}}
	var ino os.FileInfo
	for i, s := range steps {
		got, err := RaiseEpochFloor(p, s.epoch)
		if err != nil || got != s.want {
			t.Fatalf("step %d: %v %v", i, got, err)
		}
		fi, _ := os.Stat(p)
		if !s.want && ino != nil && !os.SameFile(ino, fi) {
			t.Errorf("step %d: the file was rewritten without a rise", i)
		}
		ino = fi
		if f, _ := LoadEpochFloor(p); f != s.floor {
			t.Errorf("step %d: floor %d, want %d", i, f, s.floor)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	_ = os.WriteFile(p, []byte("x\n"), 0o600)
	if _, err := LoadEpochFloor(p); err == nil {
		t.Error("a corrupt floor file must be an error")
	}
}

func TestEpochRegressed_RSW29_OnlyAnEstablishedWitnessCanRegress(t *testing.T) {
	cases := []struct {
		floor, epoch uint64
		mode         string
		want         bool
	}{
		{7, 7, ModeEstablished, false},
		{7, 8, ModeEstablished, false},
		{7, 3, ModeEstablished, true},
		{7, 0, ModeEstablished, true},
		{7, 3, ModeStartup, false}, // still recovering: the node's renewal is what it adopts
		{7, 3, ModeFaulted, false},
		{7, 3, ModeStopping, false},
		{0, 0, ModeEstablished, false}, // a node that has seen nothing
	}
	for _, c := range cases {
		if got := EpochRegressed(c.floor, c.epoch, c.mode); got != c.want {
			t.Errorf("floor %d epoch %d %s: %v, want %v", c.floor, c.epoch, c.mode, got, c.want)
		}
	}
}
