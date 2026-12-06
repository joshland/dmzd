// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import "testing"

// TestFlockListed_RHA41_ReadsProcLocks (Q-HA-46): the apply lock counts as held only for a granted FLOCK on that device and inode; a waiter
// ("->"), a POSIX lock or another file does not.
func TestFlockListed_RHA41_ReadsProcLocks(t *testing.T) {
	locks := "1: POSIX  ADVISORY  WRITE 700 00:1a:99 0 EOF\n" +
		"2: FLOCK  ADVISORY  WRITE 812 00:1a:1234 0 EOF\n" +
		"2: -> FLOCK  ADVISORY  WRITE 813 00:1a:555 0 EOF\n"
	cases := []struct {
		maj, min, ino uint64
		want          bool
	}{
		{0, 0x1a, 1234, true},
		{0, 0x1a, 99, false},  // POSIX
		{0, 0x1a, 555, false}, // only a waiter
		{0, 0x1b, 1234, false},
	}
	for _, c := range cases {
		if got := flockListed(locks, c.maj, c.min, c.ino); got != c.want {
			t.Errorf("%x:%x:%d = %v, want %v", c.maj, c.min, c.ino, got, c.want)
		}
	}
}
