// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"strings"
	"testing"
)

// R-WEB-33: after the file is placed, the install offers the initial takeover (`dmzctl bootstrap`, which shows its plan, asks again and hands the interfaces
// over under a dead-man timer). The offer says what the takeover does to a network connection; "no" runs nothing and says how to do it later.
func TestTakeover_RWEB33_OffersBootstrapAfterTheInstall(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  string
		runErr  error
		wantRun bool
		wantErr bool
		wantOut []string
	}{
		{"yes", "y", nil, true, false, []string{"dead-man", "dmzctl host confirm"}},
		{"no", "n", nil, false, false, []string{"Not taken over", "sudo dmzctl bootstrap"}},
		{"empty is no", "", nil, false, false, []string{"Not taken over"}},
		{"the takeover fails", "y", errors.New("exit status 1"), true, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ran [][]string
			var asked []string
			ask := func(p string) (string, bool) { asked = append(asked, p); return tc.answer, true }
			run := func(argv []string) error { ran = append(ran, argv); return tc.runErr }
			var out strings.Builder
			err := OfferTakeover(ask, run, &out)
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v", err)
			}
			if got := len(ran) > 0; got != tc.wantRun {
				t.Errorf("ran = %v, want %v", ran, tc.wantRun)
			}
			if tc.wantRun && strings.Join(ran[0], " ") != "sudo dmzctl bootstrap" {
				t.Errorf("ran %q, want sudo dmzctl bootstrap", ran[0])
			}
			if len(asked) != 1 || !strings.Contains(asked[0], "network") || !strings.Contains(asked[0], "[y/N]") {
				t.Errorf("the question must say what a takeover does to a network connection: %q", asked)
			}
			for _, w := range tc.wantOut {
				if !strings.Contains(out.String(), w) && !strings.Contains(asked[0], w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
		})
	}
}
