// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rootRuleTree(ran *[]string) *Spec {
	run := func(name string) func(*Ctx, *Args) int {
		return func(*Ctx, *Args) int { *ran = append(*ran, name); return 0 }
	}
	return &Spec{Name: "dmzctl", Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String}, {Names: []string{"--host"}, Dest: "remote_host", Kind: String}},
		Subs: []*Spec{
			{Name: "status", Root: RootPartial, Run: run("status")},
			{Name: "validate", Root: RootConfig, Args: []*Arg{{Name: "file", N: Optional}}, Run: run("validate")},
			{Name: "help", Root: RootNone, Run: run("help")},
			{Name: "ha", Root: RootYes, Subs: []*Spec{
				{Name: "failover", Run: run("ha failover")},
				{Name: "convert", Root: RootConfig, Run: run("ha convert")},
			}},
			{Name: "migrate", Root: RootYes, Subs: []*Spec{{Name: "opnsense", Flags: []*Flag{{Names: []string{"--import-secrets"}, Dest: "import-secrets", Kind: Bool}, {Names: []string{"--in"}, Dest: "in", Kind: String}},
				RootFn: func(a *Args) RootNeed {
					if a.Bool("import-secrets") {
						return RootInherit
					}
					return RootNone
				}, Run: run("migrate opnsense")}}},
			{Name: "legacy", Run: run("legacy")}, // declares nothing: no rule (the tree test in cmd/dmzctl forbids this for dmzctl)
		}}
}

// R-CLI-89: a command that needs root stops at once with one line that names the sudo command; a config reader stops only when its file is
// unreadable; status runs and says that its view is partial; --host, $DMZ_ROOT, root itself and a context without a user apply no rule.
func TestRootRule_RCLI89(t *testing.T) {
	dir := t.TempDir()
	readable := filepath.Join(dir, "ok.yml")
	locked := filepath.Join(dir, "locked.yml")
	for _, p := range []string{readable, locked} {
		if err := os.WriteFile(p, []byte("x: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	lockedWorks := os.Geteuid() == 0 // root reads a 0000 file: the config cases below are then not testable
	tests := []struct {
		name    string
		argv    []string
		euid    int
		env     map[string]string
		code    int
		ran     bool
		stderr  string // exact; "" means empty
		partial bool   // the stderr is the partial-view line (checked by substring)
	}{
		{"root may", []string{"ha", "failover"}, 0, nil, 0, true, "", false},
		{"refused, inherited from the group", []string{"ha", "failover"}, 1000, nil, 1, false, "dmzctl ha failover needs root: run sudo dmzctl ha failover\n", false},
		{"the sudo line keeps the arguments, quoted", []string{"-c", "my file.yml", "ha", "failover"}, 1000, nil, 1, false, "dmzctl ha failover needs root: run sudo dmzctl -c 'my file.yml' ha failover\n", false},
		{"a sub declares less than its group", []string{"-c", readable, "ha", "convert"}, 1000, nil, 0, true, "", false},
		{"help never needs root", []string{"help"}, 1000, nil, 0, true, "", false},
		{"config reader, readable file", []string{"validate", readable}, 1000, nil, 0, true, "", false},
		{"config reader, -c readable", []string{"-c", readable, "validate"}, 1000, nil, 0, true, "", false},
		{"config reader, missing file is the command's business", []string{"validate", filepath.Join(dir, "none.yml")}, 1000, nil, 0, true, "", false},
		{"status runs and says it is partial", []string{"status"}, 1000, nil, 0, true, "dmzctl status: not run as root, so this is a partial view", true},
		{"RootFn waives", []string{"migrate", "opnsense", "--in", "x"}, 1000, nil, 0, true, "", false},
		{"RootFn falls back to the group", []string{"migrate", "opnsense", "--in", "x", "--import-secrets"}, 1000, nil, 1, false, "dmzctl migrate opnsense needs root: run sudo dmzctl migrate opnsense --in x --import-secrets\n", false},
		{"$DMZ_ROOT: a scratch root, no rule", []string{"ha", "failover"}, 1000, map[string]string{"DMZ_ROOT": dir}, 0, true, "", false},
		{"no declaration, no rule", []string{"legacy"}, 1000, nil, 0, true, "", false},
	}
	if !lockedWorks {
		tests = append(tests, []struct {
			name    string
			argv    []string
			euid    int
			env     map[string]string
			code    int
			ran     bool
			stderr  string
			partial bool
		}{
			{"config reader, unreadable file", []string{"validate", locked}, 1000, nil, 1, false, "dmzctl validate needs root to read " + locked + ": run sudo dmzctl validate " + locked + "\n", false},
			{"config reader, -c unreadable", []string{"-c", locked, "validate"}, 1000, nil, 1, false, "dmzctl validate needs root to read " + locked + ": run sudo dmzctl -c " + locked + " validate\n", false},
		}...)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ran []string
			c, _, errb, _ := testCtx()
			c.Env = func(k string) string { return tc.env[k] }
			euid := tc.euid
			c.Euid = func() int { return euid }
			code := Execute(c, rootRuleTree(&ran), tc.argv)
			if code != tc.code || (len(ran) > 0) != tc.ran {
				t.Errorf("exit %d (want %d), ran %v (want %v); stderr %q", code, tc.code, ran, tc.ran, errb.String())
			}
			if tc.partial {
				if !strings.HasPrefix(errb.String(), tc.stderr) || !strings.Contains(errb.String(), "run sudo dmzctl status") {
					t.Errorf("stderr %q", errb.String())
				}
			} else if errb.String() != tc.stderr {
				t.Errorf("stderr %q, want %q", errb.String(), tc.stderr)
			}
		})
	}
}

// R-CLI-89: with --host the command runs on the remote box, so the local user needs no root; a nested Execute (a step of a command that
// passed the rule) is not checked again; a context without Euid (the tests, the other programs) applies no rule.
func TestRootRule_RCLI89_RemoteNestedAndNoUser(t *testing.T) {
	saved := RemoteHook
	defer func() { RemoteHook = saved }()
	remote := 0
	RemoteHook = func(*Ctx, string, *Spec, *Args) int { remote++; return 0 }
	var ran []string
	c, _, errb, _ := testCtx()
	c.Euid = func() int { return 1000 }
	if code := Execute(c, rootRuleTree(&ran), []string{"--host", "fw1", "ha", "failover"}); code != 0 || remote != 1 || errb.Len() != 0 {
		t.Errorf("--host: exit %d, remote %d, stderr %q", code, remote, errb.String())
	}

	ran = nil
	c, _, _, _ = testCtx()
	c.Euid = func() int { return 1000 }
	outer := &Spec{Name: "dmzctl", Subs: []*Spec{{Name: "bootstrap", Root: RootNone, Run: func(c *Ctx, _ *Args) int {
		return Execute(c, rootRuleTree(&ran), []string{"ha", "failover"})
	}}}}
	if code := Execute(c, outer, []string{"bootstrap"}); code != 0 || len(ran) != 1 {
		t.Errorf("nested: exit %d, ran %v", code, ran)
	}

	ran = nil
	c, _, _, _ = testCtx() // Euid nil
	if code := Execute(c, rootRuleTree(&ran), []string{"ha", "failover"}); code != 0 || len(ran) != 1 {
		t.Errorf("no Euid: exit %d, ran %v", code, ran)
	}
}

func TestEffectiveRoot_RCLI89(t *testing.T) {
	var ran []string
	root := rootRuleTree(&ran)
	for path, want := range map[string]RootNeed{"status": RootPartial, "ha failover": RootYes, "ha convert": RootConfig, "help": RootNone, "legacy": RootInherit, "migrate opnsense": RootYes} {
		if got := EffectiveRoot(root, strings.Fields(path), nil); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}
