// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A minimal valid v1 document (R-UPG-1): the upgrade must touch only the schema_version line.
const v1Doc = `# standalone firewall
schema_version: 1
hostname: fw
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}   # the WAN NIC
  name: wan0
  mode: gateway
  address: 203.0.113.2/29
  gateway: 203.0.113.1
lan:
  match: {mac: "aa:bb:cc:dd:ee:02"}
  name: lan0
  address: 10.20.0.1/24
  dhcp: {enabled: false}
`

func TestUpgrade_RUPG1_RewritesOnlyTheVersionLine(t *testing.T) {
	want := strings.Replace(v1Doc, "schema_version: 1", "schema_version: 2", 1)
	got, changed, msg, err := Upgrade([]byte(v1Doc))
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if string(got) != want {
		t.Errorf("bytes differ:\n%s", firstDiff(want, string(got)))
	}
	if msg != "schema_version 1 -> 2" {
		t.Errorf("msg %q", msg)
	}
}

func TestUpgrade_RUPG1_Cases(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		want    string // expected output when changed
		changed bool
		msg     string // substring of msg
		errSub  string // substring of the error, if refused
	}{
		{
			name:    "version line with a comment keeps the comment",
			src:     "schema_version: 1   # legacy\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			want:    "schema_version: 2   # legacy\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			changed: true, msg: "1 -> 2",
		},
		{
			name:    "missing key gets the first line",
			src:     "hostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			want:    "schema_version: 2\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			changed: true, msg: "added schema_version: 2",
		},
		{
			name:    "missing key under a leading document marker",
			src:     "---\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			want:    "---\nschema_version: 2\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			changed: true, msg: "added schema_version: 2",
		},
		{
			name:    "already v2 is left alone",
			src:     "schema_version: 2\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			changed: false, msg: "already schema_version 2",
		},
		{
			name:   "a document that does not validate is refused with the errors",
			src:    "schema_version: 1\nhostname: fw\nbogus_section: 1\n",
			errSub: "bogus_section",
		},
		{
			name:   "a document that does not load is refused",
			src:    "schema_version: [1\n",
			errSub: "does not load",
		},
		{
			name:   "a quoted version is refused, not guessed at",
			src:    "schema_version: \"1\"\nhostname: fw\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  mode: gateway\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.1/24\n  dhcp: {enabled: false}\n",
			errSub: "schema_version: must be 1 or 2",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, msg, err := Upgrade([]byte(tc.src))
			if tc.errSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("want error containing %q, got %v", tc.errSub, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if changed != tc.changed || !strings.Contains(msg, tc.msg) {
				t.Errorf("changed %v msg %q, want changed %v msg containing %q", changed, msg, tc.changed, tc.msg)
			}
			if changed && string(got) != tc.want {
				t.Errorf("bytes differ:\n%s", firstDiff(tc.want, string(got)))
			}
			if !changed && string(got) != tc.src {
				t.Errorf("an unchanged file must come back as it was")
			}
		})
	}
}

func TestUpgradeCmd_RUPG1_InPlaceWritesBackup(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "gateway.yml")
	if err := os.WriteFile(in, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "migrate", "upgrade", in)
	if code != 0 || errs != "" {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, "schema_version 1 -> 2") || !strings.Contains(out, ".bak") {
		t.Errorf("out %q", out)
	}
	bak, err := os.ReadFile(in + ".bak")
	if err != nil || string(bak) != v1Doc {
		t.Errorf("backup: %v, %q", err, bak)
	}
	got, _ := os.ReadFile(in)
	if string(got) != strings.Replace(v1Doc, "schema_version: 1", "schema_version: 2", 1) {
		t.Errorf("in place: %q", got)
	}
	if st, _ := os.Stat(in); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
}

func TestUpgradeCmd_RUPG1_OutLeavesInputAlone(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "gateway.yml")
	out := filepath.Join(dir, "v2.yml")
	if err := os.WriteFile(in, []byte(v1Doc), 0o640); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "migrate", "upgrade", in, "--out", out); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	if b, _ := os.ReadFile(in); string(b) != v1Doc {
		t.Error("input changed")
	}
	if _, err := os.Stat(in + ".bak"); !os.IsNotExist(err) {
		t.Error("--out must not write a .bak")
	}
	if b, _ := os.ReadFile(out); string(b) != strings.Replace(v1Doc, "schema_version: 1", "schema_version: 2", 1) {
		t.Errorf("out: %q", b)
	}
}

func TestUpgradeCmd_RUPG1_RefusesInvalidAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "gateway.yml")
	bad := "schema_version: 1\nbogus_section: 1\n"
	if err := os.WriteFile(in, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "migrate", "upgrade", in)
	if code == 0 || !strings.Contains(errs, "bogus_section") {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	if _, err := os.Stat(in + ".bak"); !os.IsNotExist(err) {
		t.Error("a refused file must not get a backup")
	}
	if b, _ := os.ReadFile(in); string(b) != bad {
		t.Error("a refused file must not change")
	}
}

func firstDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return "line " + strconv.Itoa(i+1) + ":\n want: " + a + "\n  got: " + b
		}
	}
	return "identical"
}
