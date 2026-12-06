// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestPaths_RAPPLY44_RCLI1_RenderedFilesRunInstalledBinaries: the apply installs no tools (R-APPLY-44), so every dmz program a rendered file runs from
// /usr/bin must be one the package builds from cmd/ and installs to /usr/bin (R-CLI-1). A golden that names a program the package does not ship fails.
func TestPaths_RAPPLY44_RCLI1_RenderedFilesRunInstalledBinaries(t *testing.T) {
	pkg, err := os.ReadFile(filepath.Join("..", "..", "packaging", "arch", "PKGBUILD"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(pkg)
	built := map[string]bool{}
	if m := regexp.MustCompile(`(?m)^\s*for p in ([a-z0-9 -]+); do`).FindStringSubmatch(text); m != nil {
		for _, p := range strings.Fields(m[1]) {
			if _, err := os.Stat(filepath.Join("..", "..", "cmd", p)); err == nil {
				built[p] = true
			}
		}
	}
	if len(built) == 0 {
		t.Fatal("no build loop found in the PKGBUILD")
	}
	installed := func(p string) bool {
		return strings.Contains(text, `"$pkgdir/usr/bin/`+p+`"`) || (strings.Contains(text, `"$pkgdir/usr/bin/$b"`) && regexp.MustCompile(`for b in [^;]*\b`+regexp.QuoteMeta(p)+`\b`).MatchString(text))
	}
	use := regexp.MustCompile(`/usr/bin/(dmz[a-z0-9-]*)`)
	seen := map[string]bool{}
	err = filepath.WalkDir(filepath.Join("..", "..", "reference", "golden"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range use.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("no golden runs a dmz program: the walk found nothing")
	}
	for prog := range seen {
		if !built[prog] || !installed(prog) {
			t.Errorf("a rendered file runs /usr/bin/%s, which the package does not build from cmd/ and install to /usr/bin", prog)
		}
	}
}
