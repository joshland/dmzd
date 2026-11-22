// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"strings"
	"testing"
)

// R-CLI-52 (host adopt): the draft must validate. gateway.yml's hostname is ONE lowercase label (letters, digits, hyphens), and the machine's own hostname is often a
// fully qualified name (rig run 741: dmz-testhosta-2.ashbyte.com), so the draft takes its first label, lowercased, and says so.
func TestAdopt_RCLI52_HostnameIsAValidLabel(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"fw-a", "fw-a"},
		{"dmz-testhosta-2.ashbyte.com", "dmz-testhosta-2"},
		{"FW_One", "fw-one"},
		{"  Edge.Example.NET\n", "edge"},
		{"-x-", "x"},
		{"a.b.c", "a"},
		{"", "gateway"},
		{"...", "gateway"},
		{"___", "gateway"},
		{strings.Repeat("a", 70), strings.Repeat("a", 63)},
		{"ünï", "n"},
	} {
		if got := cleanHostname(tc.in); got != tc.want {
			t.Errorf("cleanHostname(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got := cleanHostname(tc.in); !validHostnameLabel(got) {
			t.Errorf("cleanHostname(%q) = %q is not a valid hostname label", tc.in, got)
		}
	}
}

func TestAdopt_RCLI52_DraftOfAnFQDNBoxValidates(t *testing.T) {
	n, err := ParseNet("Dmz-TestHostA-2.ashbyte.com", twoNics, routeStatic, resolv, "203.0.113.2")
	if err != nil {
		t.Fatal(err)
	}
	d := MakeDraft(n, "2026-11-21")
	if !strings.Contains(d.YAML, "hostname: dmz-testhosta-2\n") {
		t.Errorf("the draft keeps the first label, lowercased:\n%s", d.YAML)
	}
	if err := validates(t, d.YAML); err != nil {
		t.Errorf("the draft of a box with a fully qualified hostname must validate: %v\n%s", err, d.YAML)
	}
	if !strings.Contains(strings.Join(d.Notes, "\n"), "hostname") {
		t.Errorf("the notes say the hostname was shortened: %v", d.Notes)
	}
}
