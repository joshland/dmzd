// SPDX-License-Identifier: GPL-2.0-only

// Package skills tests the skill files shipped with dmzd (Q-AI-1): the templates are the repo's examples and validate, the references exist,
// and no file holds a secret.
package skills

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

const skillDir = "dmzd-gateway"

// readExample is an example's node file joined with its dmzd.yml (R-CFG-58, R-CFG-59): a template is the one merged document.
func readExample(t *testing.T, p string) string {
	t.Helper()
	b, err := testutil.ReadExample(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSkill_RAI5_FrontMatter(t *testing.T) {
	s := read(t, filepath.Join(skillDir, "SKILL.md"))
	m := regexp.MustCompile(`(?s)\A---\nname: ([a-z0-9-]+)\ndescription: (.+?)\n---\n`).FindStringSubmatch(s)
	if m == nil || m[1] != "dmzd-gateway" || len(m[2]) < 40 {
		t.Fatalf("SKILL.md front matter: %q", m)
	}
	for _, must := range []string{"secrets never pass through you", "dmzctl secret", "schema_version: 2", "dmzctl validate", "dmzctl diagram"} {
		if !strings.Contains(strings.ToLower(s), strings.ToLower(must)) {
			t.Errorf("SKILL.md lacks %q", must)
		}
	}
}

func TestSkill_ReferencedFilesExist(t *testing.T) {
	s := read(t, filepath.Join(skillDir, "SKILL.md"))
	for _, m := range regexp.MustCompile("`((?:references|scripts)/[A-Za-z0-9_./-]+)`").FindAllStringSubmatch(s, -1) {
		if _, err := os.Stat(filepath.Join(skillDir, m[1])); err != nil {
			t.Errorf("SKILL.md names %s: %v", m[1], err)
		}
	}
	if st, err := os.Stat(filepath.Join(skillDir, "scripts/validate.sh")); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Errorf("scripts/validate.sh must be executable: %v", err)
	}
}

// TestSkill_TemplatesAreTheExamples: a template is a copy of an example (so it validates and renders with the same tests) and itself validates.
func TestSkill_TemplatesAreTheExamples(t *testing.T) {
	for tmpl, ex := range map[string]string{
		"single.yml":           "../examples/standalone/node.yml",
		"vip-ha-node-a.yml":    "../examples/vip-ha/node-a.yml",
		"shared-ha-node-a.yml": "../examples/shared-ha/node-a.yml",
	} {
		got := read(t, filepath.Join(skillDir, "references/templates", tmpl))
		if got != readExample(t, ex) {
			t.Errorf("%s differs from %s: copy it again", tmpl, ex)
		}
		doc, err := config.Parse([]byte(got))
		if err != nil {
			t.Fatal(err)
		}
		if errs := validate.Validate(doc); len(errs) > 0 {
			t.Errorf("%s: %v", tmpl, errs)
		}
		if !strings.Contains(got, "schema_version: 2") {
			t.Errorf("%s is not schema v2", tmpl)
		}
	}
}

// TestSkill_RAI5_NoSecretInTheSkill: no key, token or PEM block in any skill file.
func TestSkill_RAI5_NoSecretInTheSkill(t *testing.T) {
	bad := []*regexp.Regexp{regexp.MustCompile(`[A-Za-z0-9+/]{43}=`), regexp.MustCompile(`-----BEGIN `), regexp.MustCompile(`(?i)bearer [A-Za-z0-9._~+/-]{16,}`)}
	filepath.WalkDir(skillDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		s := read(t, p)
		for _, re := range bad {
			if re.MatchString(s) {
				t.Errorf("%s matches %s", p, re)
			}
		}
		return nil
	})
}

// R-AI-7: the skill has a features step that names the command and the tool, puts time and CAKE first and never pushes core plumbing.
func TestSkill_RAI7_Step(t *testing.T) {
	s := read(t, filepath.Join(skillDir, "SKILL.md"))
	for _, must := range []string{"dmzctl features", "dmz_features", "time service and CAKE", "never pushed"} {
		if !strings.Contains(s, must) {
			t.Errorf("SKILL.md lacks %q", must)
		}
	}
}
