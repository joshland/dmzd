// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// A minimal valid v1 document (R-MIG-21): the upgrade must touch only the schema_version line.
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

func TestUpgrade_RMIG21_RewritesOnlyTheVersionLine(t *testing.T) {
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

func TestUpgrade_RMIG21_Cases(t *testing.T) {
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
			errSub: "schema_version: must be 1, 2 or 3",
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

func TestUpgradeCmd_RMIG21_InPlaceWritesBackup(t *testing.T) {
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

func TestUpgradeCmd_RMIG21_OutLeavesInputAlone(t *testing.T) {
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

func TestUpgradeCmd_RMIG21_RefusesInvalidAndWritesNothing(t *testing.T) {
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

// R-CFG-61: dmzctl migrate split.
func TestSplit_RCFG61_SplitsKeepsABackupAndTheMergeIsTheOriginal(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
	}{
		{"schema 2", strings.Replace(v1Doc, "schema_version: 1", "schema_version: 2", 1) + "firewall:\n  lan_to_wan: allow\n"},
		{"schema 1 is raised first", v1Doc + "firewall:\n  lan_to_wan: allow\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			legacy := filepath.Join(dir, "gateway.yml")
			_ = os.WriteFile(legacy, []byte(tc.doc), 0o640)
			c, out, errb := testCtx(t)
			if err := SplitLegacy(c, dir, false); err != nil {
				t.Fatalf("%v\n%s%s", err, out, errb)
			}
			if _, err := os.Stat(legacy); err == nil {
				t.Error("the live gateway.yml must be gone after the split")
			}
			baks, _ := filepath.Glob(legacy + ".bak-*")
			if len(baks) != 1 {
				t.Fatalf("one backup of the old file, got %v", baks)
			}
			if b, _ := os.ReadFile(baks[0]); string(b) != tc.doc {
				t.Error("the backup is the old file byte for byte")
			}
			n, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
			s, _ := os.ReadFile(filepath.Join(dir, "dmzd.yml"))
			if !strings.Contains(string(n), "hostname: fw") || !strings.Contains(string(s), "firewall:") || strings.Contains(string(s), "hostname") {
				t.Errorf("each key in its file:\nnode.yml\n%s\ndmzd.yml\n%s", n, s)
			}
			if !strings.Contains(string(n), "schema_version: 2") || !strings.Contains(string(s), "schema_version: 2") {
				t.Error("both files carry schema_version: 2")
			}
			// a second split refuses and changes nothing
			if err := SplitLegacy(c, dir, false); err == nil {
				t.Error("a split box is not split again")
			}
		})
	}
}

func TestSplit_RCFG61_DryRunAndRefusalsChangeNothing(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "gateway.yml")
	doc := strings.Replace(v1Doc, "schema_version: 1", "schema_version: 2", 1)
	_ = os.WriteFile(legacy, []byte(doc), 0o640)
	c, out, _ := testCtx(t)
	if err := SplitLegacy(c, dir, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "# node.yml") || !strings.Contains(out.String(), "# dmzd.yml") {
		t.Errorf("--dry-run prints both files:\n%s", out)
	}
	if b, _ := os.ReadFile(legacy); string(b) != doc {
		t.Error("--dry-run changes nothing")
	}
	if _, err := os.Stat(filepath.Join(dir, "node.yml")); err == nil {
		t.Error("--dry-run writes no node.yml")
	}
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, "gateway.yml"), []byte("schema_version: 2\nhostname: fw\n"), 0o640) // does not validate: no wan, no lan
	if err := SplitLegacy(c, bad, false); err == nil {
		t.Error("a file that does not validate is refused")
	}
	if _, err := os.Stat(filepath.Join(bad, "gateway.yml")); err != nil {
		t.Error("a refusal leaves gateway.yml as it was")
	}
}

func testCtx(t *testing.T) (*cli.Ctx, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	return &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Ctx: context.Background(),
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}, Now: func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }}, out, errb
}

// TestResplit_RCFG66_MovesTheSharedHAPartOnASplitBox: a box split before R-CFG-66 (fw1 of the field pair) has ha.vip, vrid and the secrets in node.yml;
// `migrate split` there splits again: node.yml keeps role, interface, peer; dmzd.yml gets ha_shared; the merged document is unchanged; both old files
// are kept; a second run moves nothing; a dmzd.yml with links: is refused (links legacy first).
// R-CFG-67 too: the zone's settings move with it; each file keeps its opening comment.
func TestResplit_RCFG66_MovesTheSharedHAPartOnASplitBox(t *testing.T) {
	dir := t.TempDir()
	np, mp := filepath.Join(dir, "node.yml"), filepath.Join(dir, "dmzd.yml")
	node := "# fw1: the admin's note\nschema_version: 2\nhostname: fw1\nlan:\n  name: lan0\n  address: 10.0.0.3/24\n  remote_networks: [10.30.0.0/16]\n" +
		"ha:\n  enabled: true\n  role: secondary\n  interface: {link: ha0, address: 192.168.255.2/30}\n  peer: 192.168.255.1\n" +
		"  vip: {lan: 10.0.0.1/24, wan: 203.0.113.5/29}\n  vrid: 10\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n"
	main := "# the pair's policy\nschema_version: 2\nfirewall:\n  lan_to_wan: allow\n"
	_ = os.WriteFile(np, []byte(node), 0o644)
	_ = os.WriteFile(mp, []byte(main), 0o640)
	before, _ := config.Merge([]byte(node), []byte(main))
	c, out, errb := testCtx(t)
	if err := Resplit(c, mp, true); err != nil || !strings.Contains(out.String(), "+ha_shared:") {
		t.Fatalf("dry run: %v\n%s%s", err, out, errb)
	}
	if b, _ := os.ReadFile(np); string(b) != node {
		t.Fatal("the dry run changed node.yml")
	}
	if err := Resplit(c, mp, false); err != nil {
		t.Fatalf("%v\n%s", err, errb)
	}
	nb, _ := os.ReadFile(np)
	mb, _ := os.ReadFile(mp)
	if strings.Contains(string(nb), "vip") || strings.Contains(string(nb), "vrid") || strings.Contains(string(nb), "remote_networks") ||
		!strings.Contains(string(nb), "peer: 192.168.255.1") || !strings.HasPrefix(string(nb), "# fw1: the admin's note\n") {
		t.Errorf("node.yml:\n%s", nb)
	}
	if !strings.Contains(string(mb), "ha_shared:") || !strings.Contains(string(mb), "wan: 203.0.113.5/29") || !strings.Contains(string(mb), "lan_to_wan: allow") ||
		!strings.Contains(string(mb), "remote_networks: [10.30.0.0/16]") || !strings.HasPrefix(string(mb), "# the pair's policy\n") { // R-CFG-67, the heads kept
		t.Errorf("dmzd.yml:\n%s", mb)
	}
	after, _ := config.Merge(nb, mb)
	a, _ := config.Parse(before)
	b, _ := config.Parse(after)
	if config.Canonical(a) != config.Canonical(b) {
		t.Errorf("the configuration changed:\n%s", after)
	}
	if baks, _ := filepath.Glob(filepath.Join(dir, "*.bak-*")); len(baks) != 2 {
		t.Errorf("both old files kept: %v", baks)
	}
	out.Reset()
	if err := Resplit(c, mp, false); err != nil || !strings.Contains(out.String(), "nothing to move") {
		t.Errorf("a second run: %v %s", err, out)
	}
	_ = os.WriteFile(mp, append(mb, []byte("links:\n  - {name: x, kind: ethernet, match: {name: ens9}}\n")...), 0o640)
	if err := Resplit(c, mp, false); err == nil || !strings.Contains(err.Error(), "dmzctl links legacy") {
		t.Errorf("links in dmzd.yml: %v", err)
	}
}
