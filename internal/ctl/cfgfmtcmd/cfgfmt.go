// SPDX-License-Identifier: GPL-2.0-only

// Package cfgfmtcmd is `dmzctl fmt`: rewrite a gateway.yml into the standard shape and show what changed (Q-CFG-10, R-CFG-56).
package cfgfmtcmd

import (
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/cfgfmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func init() { cli.Register(Spec()) }

// Spec is the `fmt` command (R-CFG-56).
func Spec() *cli.Spec {
	return &cli.Spec{Name: "fmt", Root: cli.RootConfig, Help: "rewrite the configuration into the standard shape and show the diff",
		Desc: "Expands anchors, aliases and merge keys (the loader refuses them, R-CFG-48), writes a boolean as true or false, indents by two and keeps the comments.\n" +
			"It prints what it changed beyond layout, one line each (an expanded alias or merge says where it came from), and then the diff. Without --write nothing is touched.\n" +
			"The rewrite is refused unless the new file loads to exactly what the old one means. --check exits 1 when the file is not in the standard shape (for a script or CI).\n" +
			"--write keeps the old file as FILE.bak and replaces FILE atomically. With no FILE the configured one is used.",
		Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the configuration file to format (default: the configured one)"}},
		Flags: []*cli.Flag{
			{Names: []string{"--write", "-w"}, Dest: "write", Kind: cli.Bool, Help: "replace the file (the old one is kept as FILE.bak)"},
			{Names: []string{"--check"}, Dest: "check", Kind: cli.Bool, Help: "exit 1 when the file would change; print nothing else"},
		},
		Run: run}
}

// R-CLI-98, R-CFG-56
func run(c *cli.Ctx, a *cli.Args) int {
	in := a.Str("file")
	if in == "" {
		in = c.ConfigPath(a)
	}
	st, err := os.Stat(in)
	if err != nil {
		return c.Failf("cannot read %s: %v", in, err)
	}
	src, err := os.ReadFile(in)
	if err != nil {
		return c.Failf("cannot read %s: %v", in, err)
	}
	r, err := cfgfmt.Format(src)
	if err != nil {
		return c.Failf("%s: %v", in, err)
	}
	if r.Same {
		if !a.Bool("check") {
			c.Printf("%s: already in the standard shape\n", in)
		}
		return 0
	}
	if a.Bool("check") {
		return 1
	}
	if rep := cfgfmt.Report(r.Changes); rep != "" {
		c.Printf("%s", rep)
		c.Printf("\n")
	}
	c.Printf("%s", cfgfmt.Unified(src, r.Out, in, in+" (formatted)"))
	if !a.Bool("write") {
		c.Printf("\n%s: not written (use --write)\n", in)
		return 0
	}
	if err := os.WriteFile(in+".bak", src, st.Mode().Perm()); err != nil {
		return c.Failf("cannot write the backup: %v", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(in), ".fmt-*")
	if err != nil {
		return c.Failf("cannot write %s: %v", in, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(r.Out); err != nil {
		tmp.Close()
		return c.Failf("cannot write %s: %v", in, err)
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return c.Failf("cannot write %s: %v", in, err)
	}
	if err := tmp.Close(); err != nil {
		return c.Failf("cannot write %s: %v", in, err)
	}
	if err := os.Rename(tmp.Name(), in); err != nil {
		return c.Failf("cannot replace %s: %v", in, err)
	}
	c.Printf("\n%s: written (old file kept as %s.bak)\n", in, in)
	return 0
}
