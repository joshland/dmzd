// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"reflect"
	"strings"
	"testing"
)

// R-CLI-88: an unknown command or option at any level gets one line with the near matches and one line that says where the list is, exit 2;
// never the usage line or the whole list of names. Nonsense gets no suggestion.
func TestUnknown_RCLI88_SuggestsTheNearMatch(t *testing.T) {
	root := &Spec{Name: "dmzctl", Subs: []*Spec{
		{Name: "confirm", Run: func(*Ctx, *Args) int { return 0 }},
		{Name: "converged", Run: func(*Ctx, *Args) int { return 0 }},
		{Name: "migrate", Subs: []*Spec{{Name: "opnsense", Run: func(*Ctx, *Args) int { return 0 }}, {Name: "check", Run: func(*Ctx, *Args) int { return 0 }}}},
		{Name: "ha", Subs: []*Spec{
			{Name: "failover", Run: func(*Ctx, *Args) int { return 0 }},
			{Name: "status", Run: func(*Ctx, *Args) int { return 0 }},
			{Name: "add", Flags: []*Flag{{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: Bool}, {Names: []string{"--window"}, Dest: "window", Kind: Int}},
				Run: func(*Ctx, *Args) int { return 0 }},
		}},
		{Name: "help", Run: func(*Ctx, *Args) int { return 0 }},
	}}
	tests := []struct {
		argv []string
		want string // the whole of stderr
	}{
		{[]string{"confimr"}, "dmzctl: unknown command \"confimr\". Did you mean \"confirm\"?\ndmzctl help lists the commands.\n"},
		{[]string{"migrae", "opnsense"}, "dmzctl: unknown command \"migrae\". Did you mean \"migrate\"?\ndmzctl help lists the commands.\n"},
		{[]string{"ha", "failvoer"}, "dmzctl ha: unknown command \"failvoer\". Did you mean \"failover\"?\ndmzctl ha -h lists its commands.\n"},
		{[]string{"migrate", "opnsens"}, "dmzctl migrate: unknown command \"opnsens\". Did you mean \"opnsense\"?\ndmzctl migrate -h lists its commands.\n"},
		{[]string{"migr"}, "dmzctl: unknown command \"migr\". Did you mean \"migrate\"?\ndmzctl help lists the commands.\n"}, // a unique prefix
		{[]string{"xyzzy"}, "dmzctl: unknown command \"xyzzy\".\ndmzctl help lists the commands.\n"},
		{[]string{"ha", "add", "--dyr-run"}, "dmzctl ha add: unknown option \"--dyr-run\". Did you mean \"--dry-run\"?\ndmzctl ha add -h lists its options.\n"},
		{[]string{"ha", "add", "--windwo=5"}, "dmzctl ha add: unknown option \"--windwo\". Did you mean \"--window\"?\ndmzctl ha add -h lists its options.\n"},
		{[]string{"ha", "add", "--bogus"}, "dmzctl ha add: unknown option \"--bogus\".\ndmzctl ha add -h lists its options.\n"},
		{[]string{"--colour", "ha", "status"}, "dmzctl: unknown option \"--colour\".\ndmzctl -h lists its options.\n"},
	}
	for _, tc := range tests {
		c, out, errb, _ := testCtx()
		if code := Execute(c, root, tc.argv); code != 2 {
			t.Errorf("%v: exit %d, want 2", tc.argv, code)
		}
		if errb.String() != tc.want || out.Len() != 0 {
			t.Errorf("%v:\nstderr %q\nwant   %q\nstdout %q", tc.argv, errb.String(), tc.want, out.String())
		}
		if strings.Contains(errb.String(), "usage:") || strings.Contains(errb.String(), "choose from") {
			t.Errorf("%v: the list or the usage is printed: %q", tc.argv, errb.String())
		}
	}
}

// R-CLI-88: the distance (a swap of two neighbours counts once), the threshold and the order of several matches.
func TestSuggest_RCLI88(t *testing.T) {
	names := []string{"status", "setup", "secret", "secrets", "conn", "confirm", "config", "dns", "dhcp"}
	tests := []struct {
		tok  string
		want []string
	}{
		{"confimr", []string{"confirm"}},
		{"stauts", []string{"status"}},
		{"secert", []string{"secret"}},
		{"secretz", []string{"secret", "secrets"}},
		{"dsn", []string{"dns"}},
		{"dhpc", []string{"dhcp"}},
		{"zz", nil},
		{"qwerty", nil},
		{"conf", []string{"conn"}},    // distance 1 wins over the prefix of confirm and config
		{"confi", []string{"config"}}, // distance 1; confirm is 2
	}
	for _, tc := range tests {
		if got := suggest(tc.tok, names); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("suggest(%q) = %v, want %v", tc.tok, got, tc.want)
		}
	}
	for _, tc := range []struct {
		a, b string
		d    int
	}{{"confimr", "confirm", 1}, {"migrae", "migrate", 1}, {"failvoer", "failover", 1}, {"abc", "abc", 0}, {"", "ab", 2}, {"kitten", "sitting", 3}} {
		if got := distance(tc.a, tc.b); got != tc.d {
			t.Errorf("distance(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.d)
		}
	}
}
