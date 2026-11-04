// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"strings"
	"testing"
)

func TestMachineIDHash_QHA9(t *testing.T) {
	s := Salt(51)
	a := MachineIDHash("abc\n", s)
	if a != MachineIDHash("abc", s) || len(a) != 64 || strings.Contains(a, "abc") {
		t.Fatalf("hash %q", a)
	}
	if a == MachineIDHash("abc", Salt(52)) || MachineIDHash("", s) != "" {
		t.Fatal("salt or empty handling")
	}
}

func TestCheckPair_QHA9(t *testing.T) {
	h1, h2 := MachineIDHash("a", "s"), MachineIDHash("b", "s")
	for _, c := range []struct {
		name      string
		l, p      PairFacts
		linkLocal bool
		want      []string
	}{
		{"SameMachineID", PairFacts{h1, "ha0"}, PairFacts{h1, "ha0"}, false, []string{"machine-id"}},
		{"Distinct", PairFacts{h1, "ha0"}, PairFacts{h2, "ha0"}, true, nil},
		{"NameDiffersLinkLocal", PairFacts{h1, "ha0"}, PairFacts{h2, "eth2"}, true, []string{"ha-interface-name"}},
		{"NameDiffersNotLinkLocal", PairFacts{h1, "ha0"}, PairFacts{h2, "eth2"}, false, nil},
		{"PeerUnknownSkipped", PairFacts{h1, "ha0"}, PairFacts{}, true, nil},
		{"BothEmptyHashSkipped", PairFacts{}, PairFacts{}, false, nil},
		{"BothProblems", PairFacts{h1, "ha0"}, PairFacts{h1, "eth2"}, true, []string{"machine-id", "ha-interface-name"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := CheckPair(c.l, c.p, c.linkLocal)
			if len(got) != len(c.want) {
				t.Fatalf("got %v want %v", got, c.want)
			}
			for i, f := range got {
				if f.Code != c.want[i] {
					t.Errorf("finding %d: %s want %s", i, f.Code, c.want[i])
				}
			}
		})
	}
}
