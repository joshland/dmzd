// SPDX-License-Identifier: GPL-2.0-only

package restorepoint

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

const planted = "S3CRET-VALUE-DO-NOT-COPY"

func write(t *testing.T, root, p, content string, mode os.FileMode) {
	t.Helper()
	full := paths.RP(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func box(t *testing.T) string {
	root := t.TempDir()
	write(t, root, paths.Config, "ha:\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n", 0o644)
	write(t, root, "/etc/dmz/ha/vrrp.secret", planted, 0o600)
	write(t, root, "/var/lib/dmz/applied.json", `{"x":1}`, 0o644)
	write(t, root, "/var/lib/dmz/ha/pair.key", planted, 0o600)
	write(t, root, "/var/lib/dmz/wg/client.token", planted, 0o600)
	write(t, root, "/etc/systemd/network/10-dmz-wan.network", "[Match]\n", 0o644)
	write(t, root, "/etc/systemd/network/20-other.network", "[Match]\n", 0o644)
	return root
}

var t0 = time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)

// R-CLI-55: a point holds gateway.yml, the state, the dmz network files and the extra text; the manifest has a hash per file.
func TestTake_RCLI55_ContentsAndManifest(t *testing.T) {
	root := box(t)
	p, err := Take(root, "apply", t0, Options{Extra: map[string][]byte{"nm-units.txt": []byte("NetworkManager.service active\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(p.Name, "-apply") || p.Name[:16] != "20261121T100000Z" {
		t.Errorf("name %q", p.Name)
	}
	dir := paths.RP(root, Dir+"/"+p.Name)
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", fi.Mode())
	}
	for _, want := range []string{"etc/dmz/gateway.yml", "var/lib/dmz/applied.json", "etc/systemd/network/10-dmz-wan.network", "extra/nm-units.txt"} {
		if _, ok := p.Files[want]; !ok {
			t.Errorf("manifest lacks %s: %v", want, p.Files)
		}
		if _, err := os.Stat(filepath.Join(dir, "files", want)); err != nil {
			t.Errorf("file %s: %v", want, err)
		}
	}
	if _, ok := p.Files["etc/systemd/network/20-other.network"]; ok {
		t.Error("only the dmz network files")
	}
	if len(p.Files["etc/dmz/gateway.yml"]) != 64 {
		t.Error("sha256 hex expected")
	}
	if p.Reason != "apply" || p.Version == "" {
		t.Errorf("manifest %+v", p.Manifest)
	}
}

// R-CLI-55, report-140: a restore folder this user cannot read (root's 0700 folder, dmzctl run without root) fails the point; it never
// loops looking for a free name.
func TestTake_RCLI55_UnreadableFolderFailsInsteadOfLooping(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 folder")
	}
	root := box(t)
	base := paths.RP(root, Dir)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) })
	done := make(chan error, 1)
	go func() { _, err := Take(root, "apply", t0, Options{}); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a point was taken in a folder this user cannot read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Take did not return: it loops on an error that is not 'does not exist'")
	}
}

// R-CLI-55: secret files are never copied; their names are listed.
func TestTake_RCLI55_SecretsAreNeverCopied(t *testing.T) {
	root := box(t)
	p, err := Take(root, "apply", t0, Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(paths.RP(root, Dir), func(path string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(path)
			if bytes.Contains(b, []byte(planted)) {
				t.Errorf("secret value copied into %s", path)
			}
		}
		return nil
	})
	got := strings.Join(p.SecretsNeeded, ",")
	for _, want := range []string{"/etc/dmz/ha/vrrp.secret", "/var/lib/dmz/ha/pair.key", "/var/lib/dmz/wg/client.token"} {
		if !strings.Contains(got, want) {
			t.Errorf("secrets_needed lacks %s: %s", want, got)
		}
	}
}

// R-CLI-55: a point is never taken of the restore directory itself.
func TestTake_RCLI55_NoRecursion(t *testing.T) {
	root := box(t)
	if _, err := Take(root, "one", t0, Options{}); err != nil {
		t.Fatal(err)
	}
	p, err := Take(root, "two", t0.Add(time.Minute), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for f := range p.Files {
		if strings.Contains(f, "restore/") {
			t.Errorf("recursed: %s", f)
		}
	}
}

// R-CLI-55: the newest KeepCount points are kept, and the newest confirm point is never dropped for the count.
func TestPrune_RCLI55_Retention(t *testing.T) {
	root := box(t)
	if _, err := Take(root, "confirm", t0.Add(-10*24*time.Hour), Options{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := Take(root, "apply", t0.Add(time.Duration(i)*time.Minute), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	ps, _ := List(root)
	if len(ps) != KeepCount+1 {
		t.Fatalf("want %d (the newest %d and the last good), got %d", KeepCount+1, KeepCount, len(ps))
	}
	lg, err := LastGood(root)
	if err != nil || lg.Reason != "confirm" {
		t.Errorf("last good: %v %v", lg, err)
	}
}

// R-CLI-55: points older than MaxAge go, except the newest confirm point.
func TestPrune_RCLI55_AgeAndNewestConfirmSurvives(t *testing.T) {
	root := box(t)
	for _, tc := range []struct {
		reason string
		age    time.Duration
	}{{"confirm", 100 * 24 * time.Hour}, {"confirm", 60 * 24 * time.Hour}, {"apply", 45 * 24 * time.Hour}, {"apply", 5 * 24 * time.Hour}} {
		if _, err := Take(root, tc.reason, t0.Add(-tc.age), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Prune(root, t0); err != nil {
		t.Fatal(err)
	}
	ps, _ := List(root)
	if len(ps) != 2 {
		t.Fatalf("want the 60-day confirm point and the 5-day point, got %v", ps)
	}
	if lg, _ := LastGood(root); lg == nil || !lg.Time.Equal(t0.Add(-60*24*time.Hour)) {
		t.Errorf("the newest confirm point must survive: %v", lg)
	}
}

// R-CLI-55: Safe never fails the action: an unwritable restore directory is one stderr line.
func TestSafe_RCLI55_NeverFails(t *testing.T) {
	root := box(t)
	write(t, root, Dir, "a file where the directory belongs", 0o600)
	var e bytes.Buffer
	Safe(root, "apply", t0, &e, Options{})
	if e.Len() == 0 || strings.Count(strings.TrimSpace(e.String()), "\n") != 0 {
		t.Errorf("one line expected: %q", e.String())
	}
}

func TestGet_RCLI55_Resolves(t *testing.T) {
	root := box(t)
	p, _ := Take(root, "apply", t0, Options{})
	got, err := Get(root, p.Name)
	if err != nil || got.Name != p.Name {
		t.Fatal(err)
	}
	if _, err := Get(root, "../etc"); err == nil {
		t.Error("a path is not a point name")
	}
	if _, err := Get(root, "nope"); err == nil {
		t.Error("unknown point")
	}
	b, err := got.GatewayYML(root)
	if err != nil || !strings.Contains(string(b), "auth_pass_file") {
		t.Errorf("gateway.yml of the point: %v", err)
	}
}

// R-CFG-60: with the split layout in force a point holds node.yml and dmzd.yml (and the secrets the merged document needs are listed); GatewayYML is the
// merge of the two; on a one-file box the point is as before.
func TestRestorePoint_RCFG60_SavesBothFiles(t *testing.T) {
	const node = "hostname: fw-a\nha:\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n"
	const shared = "firewall:\n  lan_to_wan: allow\n"
	tests := []struct {
		name     string
		files    map[string]string
		wantKeys []string
		noKeys   []string
		split    bool
	}{
		{"split", map[string]string{SplitNode: node, SplitMain: shared}, []string{"etc/dmz/node.yml", "etc/dmz/dmzd.yml"}, []string{"etc/dmz/gateway.yml"}, true},
		{"legacy", map[string]string{paths.Config: node + shared}, []string{"etc/dmz/gateway.yml"}, []string{"etc/dmz/node.yml", "etc/dmz/dmzd.yml"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for p, c := range tc.files {
				write(t, root, p, c, 0o644)
			}
			write(t, root, "/etc/dmz/ha/vrrp.secret", planted, 0o600)
			p, err := Take(root, "apply", t0, Options{})
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range tc.wantKeys {
				if _, ok := p.Files[k]; !ok {
					t.Errorf("the point lacks %s: %v", k, p.Files)
				}
			}
			for _, k := range tc.noKeys {
				if _, ok := p.Files[k]; ok {
					t.Errorf("the point holds %s", k)
				}
			}
			if p.HasNodeFile() != tc.split {
				t.Errorf("HasNodeFile = %v", p.HasNodeFile())
			}
			found := false
			for _, s := range p.SecretsNeeded {
				found = found || s == "/etc/dmz/ha/vrrp.secret"
			}
			if !found {
				t.Errorf("the secret named in node.yml is not listed: %v", p.SecretsNeeded)
			}
			doc, err := p.GatewayYML(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{"hostname: fw-a", "lan_to_wan: allow"} {
				if !strings.Contains(string(doc), w) {
					t.Errorf("the restored document lacks %q:\n%s", w, doc)
				}
			}
		})
	}
}
