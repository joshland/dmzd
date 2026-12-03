// SPDX-License-Identifier: GPL-2.0-only

package cfgfmt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestFormat_RCFG56_Cases: the standard shape expands anchors, aliases and merge keys with the loader's precedence, spells booleans one way, keeps comments, and
// is stable (a second pass changes nothing). want is a text the output has to contain, and kinds the change kinds that have to be reported.
func TestFormat_RCFG56_Cases(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     []string
		kinds    []string
	}{
		{"plain document is kept", "# the box\nwan:\n  name: wan0 # uplink\n", []string{"# the box", "# uplink"}, nil},
		{"alias expanded", "a: &x {k: 1}\nb: *x\n", []string{"a: {k: 1}", "b: {k: 1}"}, []string{"alias", "anchor"}},
		{"merge expanded, own key wins", "base: &b {name: one, mtu: 1500}\nlan:\n  <<: *b\n  name: two\n", []string{"name: two", "mtu: 1500"}, []string{"merge"}},
		{"earlier merged mapping wins", "a: &a {k: A}\nb: &b {k: B, j: 1}\nc:\n  <<: [*a, *b]\n", []string{"k: A", "j: 1"}, []string{"merge"}},
		{"yes becomes true", "enabled: yes\nother: 'no'\nflag: off\n", []string{"enabled: true", "flag: false", "other: 'no'"}, []string{"bool"}},
		{"a boolean key is reported, not changed", "a:\n  on: wan\n", []string{"on: wan"}, []string{"warning"}},
		{"comments survive an expansion", "# head\nbase: &b {k: 1} # anchor\nuse: *b # use\n", []string{"# head", "# anchor", "# use"}, []string{"alias"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Format([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			out := string(r.Out)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			have := map[string]bool{}
			for _, c := range r.Changes {
				have[c.Kind] = true
			}
			for _, k := range tc.kinds {
				if !have[k] {
					t.Errorf("no %q change reported: %v", k, r.Changes)
				}
			}
			if _, err := config.Parse(r.Out); err != nil {
				t.Errorf("the output does not load: %v", err)
			}
			again, err := Format(r.Out)
			if err != nil || !again.Same {
				t.Errorf("not stable: err=%v\n%s", err, again.Out)
			}
		})
	}
}

// TestFormat_RCFG56_RefusesWhatItCannotRead: a broken document, two documents, and an alias bomb are refused, not rewritten.
func TestFormat_RCFG56_RefusesWhatItCannotRead(t *testing.T) {
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
	prev := "a"
	for _, n := range []string{"b", "c", "d", "e", "f", "g"} {
		bomb += n + ": &" + n + " [*" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + ", *" + prev + "]\n"
		prev = n
	}
	for _, tc := range []struct{ name, in string }{
		{"broken", "a: [1, 2\n"},
		{"two documents", "a: 1\n---\nb: 2\n"},
		{"alias bomb", bomb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Format([]byte(tc.in)); err == nil {
				t.Error("want an error")
			}
		})
	}
}

// TestUnified_RCFG56_Diff: the diff names the lines that changed with context, and is empty for equal texts.
func TestUnified_RCFG56_Diff(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n"
	b := "1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\n"
	got := Unified([]byte(a), []byte(b), "a", "b")
	for _, w := range []string{"--- a", "+++ b", "-5", "+five", " 4", " 6"} {
		if !strings.Contains(got, w) {
			t.Errorf("diff lacks %q:\n%s", w, got)
		}
	}
	if strings.Contains(got, " 10\n") && strings.Contains(got, " 1\n") {
		t.Errorf("context is wider than three lines:\n%s", got)
	}
	if Unified([]byte(a), []byte(a), "a", "b") != "" {
		t.Error("equal texts must give no diff")
	}
}

// TestFormat_RCFG56_ExamplesKeepTheirMeaning: every example of reference/ formats (the meaning check inside Format passes), and the result is stable.
func TestFormat_RCFG56_ExamplesKeepTheirMeaning(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	rig, _ := filepath.Glob("../../reference/examples/rig/*.yml")
	files = append(files, rig...)
	if len(files) == 0 {
		t.Fatal("no examples found")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			r, err := Format(src)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := Format(r.Out); err != nil || !again.Same {
				t.Errorf("not stable (err=%v)", err)
			}
		})
	}
}
