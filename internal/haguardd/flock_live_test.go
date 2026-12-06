// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestFlockHeld_RHA41_SeesARealFlock (Q-HA-46): on this kernel FlockHeld sees a flock another descriptor holds, and sees nothing once it is dropped.
func TestFlockHeld_RHA41_SeesARealFlock(t *testing.T) {
	if _, err := os.Stat("/proc/locks"); err != nil {
		t.Skip("no /proc/locks")
	}
	p := filepath.Join(t.TempDir(), "apply.lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	s := &System{}
	if s.FlockHeld(p) {
		t.Fatal("held before the flock")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if !s.FlockHeld(p) {
		t.Error("the flock is not seen")
	}
	f.Close()
	if s.FlockHeld(p) {
		t.Error("still held after the descriptor is closed")
	}
}
