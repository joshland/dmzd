// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
)

// TestUnifiedDiff_Difflib compares UnifiedDiff with Python's difflib.unified_diff on random edits of a text. difflib's matcher can pick a different
// (equally valid) alignment than a longest-common-subsequence walk, so only edits that touch distinct lines are generated.
func TestUnifiedDiff_Difflib(t *testing.T) {
	if _, err := exec.Command("python3", "-c", "import difflib").CombinedOutput(); err != nil {
		t.Skip("python3 not available")
	}
	r := rand.New(rand.NewSource(3))
	type pair struct{ A, B string }
	var pairs []pair
	for i := 0; i < 300; i++ {
		n := 5 + r.Intn(40)
		var a []string
		for k := 0; k < n; k++ {
			a = append(a, "line "+string(rune('a'+k%26))+string(rune('a'+k/26))+" with text\n")
		}
		b := append([]string{}, a...)
		for e := r.Intn(5); e > 0; e-- {
			pos := r.Intn(len(b) + 1)
			switch r.Intn(3) {
			case 0:
				b = append(b[:pos], append([]string{"NEW " + string(rune('A'+e)) + "\n"}, b[pos:]...)...)
			case 1:
				if pos < len(b) {
					b = append(b[:pos], b[pos+1:]...)
				}
			default:
				if pos < len(b) {
					b[pos] = "CHANGED " + b[pos]
				}
			}
		}
		pairs = append(pairs, pair{strings.Join(a, ""), strings.Join(b, "")})
	}
	in, _ := json.Marshal(pairs)
	script := `
import sys, json, difflib
out = []
for p in json.load(sys.stdin):
    out.append("".join(difflib.unified_diff(p["A"].splitlines(True), p["B"].splitlines(True), "current", "proposed", n=3)))
print(json.dumps(out))
`
	cmd := exec.Command("python3", "-I", "-c", script)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	if err := json.Unmarshal(out, &want); err != nil {
		t.Fatal(err)
	}
	bad := 0
	for i, p := range pairs {
		if got := UnifiedDiff(p.A, p.B, "current", "proposed", 3); got != want[i] {
			t.Errorf("case %d:\n got %q\nwant %q", i, got, want[i])
			if bad++; bad > 3 {
				t.Fatal("too many differences")
			}
		}
	}
}
