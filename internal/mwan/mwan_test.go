// SPDX-License-Identifier: GPL-2.0-only

package mwan

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestDecodeCheck_RMWAN2 covers the check section: the defaults, every key, and each refusal.
func TestDecodeCheck_RMWAN2(t *testing.T) {
	for _, tc := range []struct {
		name, yml string
		want      Check
		err       string
	}{
		{"absent", "", DefaultCheck(), ""},
		{"empty", "c: {}\n", DefaultCheck(), ""},
		{"all keys", "c: {targets: [public, 192.0.2.9], interval: 500ms, down_after: 2s, up_after: 1m}\n", Check{[]string{"public", "192.0.2.9"}, 500 * time.Millisecond, 2 * time.Second, time.Minute}, ""},
		{"unknown key", "c: {weight: 1}\n", Check{}, "x.weight: unknown key"},
		{"bad target", "c: {targets: [nowhere]}\n", Check{}, `x.targets: "nowhere" is not gateway`},
		{"interval too short", "c: {interval: 100ms}\n", Check{}, "x.interval: must be a duration from 200ms to 1m0s"},
		{"down_after under two intervals", "c: {interval: 2s, down_after: 3s}\n", Check{}, "x.down_after: must be at least twice the interval"},
		{"up_after under down_after", "c: {down_after: 10s, up_after: 5s}\n", Check{}, "x.up_after: must be at least down_after"},
		{"not a mapping", "c: 5\n", Check{}, "x: must be a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var v any
			if tc.yml != "" {
				doc, err := config.Parse([]byte(tc.yml))
				if err != nil {
					t.Fatal(err)
				}
				v, _ = doc.(*config.Map).Get("c")
			}
			got, errs := DecodeCheck("x", v)
			if tc.err != "" {
				if !strings.Contains(strings.Join(errs, "; "), tc.err) {
					t.Errorf("errs %q, want %q", errs, tc.err)
				}
				return
			}
			if len(errs) > 0 || strings.Join(got.Targets, ",") != strings.Join(tc.want.Targets, ",") || got.Interval != tc.want.Interval || got.DownAfter != tc.want.DownAfter || got.UpAfter != tc.want.UpAfter {
				t.Errorf("got %+v %q, want %+v", got, errs, tc.want)
			}
		})
	}
}

// TestNumbering_RMWAN3: member i has table 200+i and mark 0x100+i.
func TestNumbering_RMWAN3(t *testing.T) {
	if Table(0) != 200 || Table(3) != 203 || Mark(0) != 0x100 || Mark(14) != 0x10e {
		t.Errorf("table/mark numbering changed")
	}
}
