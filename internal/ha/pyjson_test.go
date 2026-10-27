// SPDX-License-Identifier: GPL-2.0-only

package ha

import "testing"

// The status and flap files are written as Python's json.dumps writes them (11.10.3, 11.10.4).
func TestPyJSON(t *testing.T) {
	for _, c := range []struct {
		f    float64
		want string
	}{
		{3, "3.0"}, {1761399700.2, "1761399700.2"}, {0.5, "0.5"}, {1e16, "1e+16"}, {123456789012345.0, "123456789012345.0"}, {1e-5, "1e-05"},
		{0.0001, "0.0001"}, {-2, "-2.0"}, {1761400000.4, "1761400000.4"},
	} {
		if got := pyFloat(c.f); got != c.want {
			t.Errorf("%v: %s, want %s", c.f, got, c.want)
		}
	}
	s := pyEncode(obj{{"a", "q\"\\\né\U0001F600\x01"}, {"b", []float64{}}, {"c", nil}})
	if want := `{"a": "q\"\\\n\u00e9\ud83d\ude00\u0001", "b": [], "c": null}`; s != want {
		t.Errorf("%s\n%s", s, want)
	}
}
