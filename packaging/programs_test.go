// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// shipped are the programs a package or a rig build may contain; devOnly the ones under cmd/ that never ship (R-SEC-53). A new program under cmd/ goes in
// one of the two lists, so that shipping it is a decision.
var (
	shipped = map[string]bool{"dmzd": true, "dmzctl": true, "dmz-client": true, "dmz-setup": true, "dmz-vpn": true, "dmz-ha-guard": true,
		"dmzd-witness": true, "dmz-mcp": true, "dmzd-webbs": true}
	devOnly = map[string]string{
		"dmzd-uidemo":       "the web UI on a pretend box, with a known password over plain HTTP",
		"dmzd-migrate-wasm": "built to a WebAssembly asset that dmzd-webbs embeds (make webbs-wasm), never installed as a program",
	}
)

// R-SEC-53: every program under cmd/ is either shipped or development-only; every build list of the packages and the rig names shipped programs only; and no
// packaging or rig build file names a development tool at all.
func TestPrograms_RSEC53_DevToolsNeverShip(t *testing.T) {
	dirs, err := os.ReadDir("../cmd")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if d.IsDir() && !shipped[d.Name()] && devOnly[d.Name()] == "" {
			t.Errorf("cmd/%s is neither shipped nor development-only: add it to one list in packaging/programs_test.go", d.Name())
		}
	}

	word := `[a-z][a-z0-9-]*`
	lists := []struct {
		file string
		re   *regexp.Regexp // the first group is the list
	}{
		{"arch/PKGBUILD", regexp.MustCompile(`for p in ([a-z0-9 -]+); do\n\s*\[ -d "cmd/\$p" \]`)},
		{"rpm/dmzd.spec", regexp.MustCompile(`for p in ([a-z0-9 -]+); do\n\s*\[ -d cmd/\$p \]`)},
		{"debian/rules", regexp.MustCompile(`(?m)^CMDS := ([a-z0-9 -]+)$`)},
		{"../tests/rig/dmzd_build.py", regexp.MustCompile(`(?m)^CMDS = \(([^)]*)\)`)},
		{"../tests/rig/fed_stage.py", regexp.MustCompile(`(?m)^PROGRAMS = \(([^)]*)\)`)},
	}
	for _, l := range lists {
		b, err := os.ReadFile(l.file)
		if err != nil {
			t.Fatal(err)
		}
		m := l.re.FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: the program list is not found (the test's pattern must follow the file)", l.file)
			continue
		}
		names := regexp.MustCompile(word).FindAllString(string(m[1]), -1)
		if len(names) == 0 {
			t.Errorf("%s: an empty program list", l.file)
		}
		for _, n := range names {
			if !shipped[n] {
				t.Errorf("%s builds %s, which is not a shipped program", l.file, n)
			}
		}
	}

	var files []string
	_ = filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(p, "_test.go") {
			files = append(files, p)
		}
		return nil
	})
	files = append(files, "../tests/rig/dmzd_build.py", "../tests/rig/fed_stage.py")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n := range devOnly {
			if strings.Contains(string(b), n) {
				t.Errorf("%s names the development tool %s", f, n)
			}
		}
	}
}
