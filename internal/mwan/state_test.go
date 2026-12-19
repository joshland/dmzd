// SPDX-License-Identifier: GPL-2.0-only

package mwan

import (
	"testing"
	"time"
)

// TestTracker_RMWAN6 walks a member through its states: an answer makes it up, silence for down_after takes it down, answers for up_after bring it back
// only without a gap longer than down_after, and no carrier is down at once.
func TestTracker_RMWAN6(t *testing.T) {
	c := Check{Interval: time.Second, DownAfter: 5 * time.Second, UpAfter: 30 * time.Second}
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	for _, tc := range []struct {
		name  string
		steps []struct {
			s           int
			ok, carrier bool
			want        State
		}
	}{
		{"unknown, then up at the first answer", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, false, true, Unknown}, {1, true, true, Up}}},
		{"unknown, silent for down_after", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, false, true, Unknown}, {4, false, true, Unknown}, {5, false, true, Down}}},
		{"up, silent, down", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, true, true, Up}, {5, false, true, Up}, {6, false, true, Down}}},
		{"down, back after up_after", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, true, true, Up}, {6, false, true, Down}, {10, true, true, Down}, {15, true, true, Down}, {20, true, true, Down}, {25, true, true, Down}, {30, true, true, Down}, {35, true, true, Down}, {39, true, true, Down}, {40, true, true, Up}}},
		{"a gap of 6s at 15-21 restarts the run there", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, true, true, Up}, {6, false, true, Down}, {10, true, true, Down}, {15, true, true, Down}, {21, true, true, Down}, {26, true, true, Down}, {31, true, true, Down}, {36, true, true, Down}, {41, true, true, Down}, {46, true, true, Down}, {50, true, true, Down}, {51, true, true, Up}}},
		{"no carrier is down at once", []struct {
			s           int
			ok, carrier bool
			want        State
		}{{0, true, true, Up}, {1, false, false, Down}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewTracker(c, t0)
			for _, st := range tc.steps {
				if got := tr.Observe(at(st.s), st.ok, st.carrier); got != st.want {
					t.Fatalf("at %ds: %s, want %s", st.s, got, st.want)
				}
			}
		})
	}
	if !Counts(Unknown, 0) || Counts(Unknown, 1) || !Counts(Up, 3) || Counts(Down, 0) {
		t.Error("Counts")
	}
}
