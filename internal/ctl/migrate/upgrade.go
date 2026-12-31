// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// upgradeSpec is `dmzctl migrate upgrade [FILE] [--out FILE] [--check] [--auto]`: with FILE the schema 1 to 2 line edit of one file (R-MIG-21);
// without it the box's schema migrations (R-MIG-28, Q-CFG-19).
func upgradeSpec() *cli.Spec {
	return &cli.Spec{Name: "upgrade", Root: cli.RootConfig, Help: "bring the box's configuration to the current schema (or one v1 FILE to schema 2)",
		Desc: "Without FILE: the configuration's schema migrations (R-MIG-28, Q-CFG-19). schema_version is a running serial of the layout of the files " +
			"(R-CFG-68): 1 one gateway.yml, 2 node.yml and dmzd.yml, 3 the pair's keys in dmzd.yml (ha_shared, the zones). Each pending step is listed and the " +
			"automatic ones run in order; the configuration is the same afterwards (checked), the old files are kept as FILE.bak-DATE and each step is logged " +
			"in /var/lib/dmz/migrations.log. A manual step (a links: left in dmzd.yml) stops the run and names its command. --check lists and changes nothing " +
			"(exit 1 when a step is pending); --auto (the package's post-upgrade) runs the automatic steps, names a manual one and never fails.\n" +
			"With FILE: changes the schema_version line of a v1 gateway.yml to 2 and nothing else (R-MIG-21): comments and layout stay. A file without the key " +
			"gets `schema_version: 2` as its first line. A file already at 2 or later is left alone. A file that does not validate is refused with the validator's " +
			"errors. In place (default) the old file is kept as FILE.bak; with --out the input is not touched.",
		Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "a v1 gateway.yml to raise to schema 2 (R-MIG-21); without it, the box's configuration"}},
		Flags: []*cli.Flag{
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "with FILE: write the upgraded file here instead of in place"},
			{Names: []string{"--check"}, Dest: "check", Kind: cli.Bool, Help: "list the pending steps and change nothing (exit 1 when one is pending)"},
			{Names: []string{"--auto"}, Dest: "auto", Kind: cli.Bool, Help: "run the automatic steps, name a manual one, exit 0 (the package's post-upgrade)"},
		},
		Run: runUpgrade}
}

// runBoxUpgrade is `dmzctl migrate upgrade` without FILE (R-MIG-28).
func runBoxUpgrade(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	auto := a.Bool("auto")
	fail := func(err error) int {
		if auto { // the package transaction never fails on this; the doctor's config.upgrade row says it again
			fmt.Fprintf(c.Stderr, "dmzd: dmzctl migrate upgrade: %v\n", err)
			return 0
		}
		return c.Failf("%v", err)
	}
	steps, err := Pending(path)
	if errors.Is(err, ErrNoConfig) && auto { // a fresh install: nothing to say
		return 0
	}
	if err != nil {
		return fail(err)
	}
	if len(steps) == 0 {
		if !auto {
			c.Printf("the configuration is at schema %d: nothing to upgrade\n", config.SchemaLatest)
		}
		return 0
	}
	if a.Bool("check") {
		for _, s := range steps {
			kind := "automatic"
			if !s.Automatic {
				kind = "manual: " + s.Command
			}
			c.Printf("pending  %-9s %s (%s; %s)\n", s.ID, s.What, kind, s.Requirement)
		}
		return 1
	}
	done, stop, err := Apply(c, path)
	for _, s := range done {
		c.Printf("done     %-9s %s\n", s.ID, s.What)
	}
	if err != nil {
		return fail(err)
	}
	if stop != nil {
		fmt.Fprintf(c.Stderr, "dmzd: a configuration step needs you: %s\n  run: %s (then dmzctl migrate upgrade again)\n", stop.What, stop.Command)
		if auto {
			return 0
		}
		return 1
	}
	return 0
}

// Upgrade returns src with its schema_version set to 2 (R-MIG-21). It refuses a file that does not load or validate as v1 and says so for a file that is already v2.
// changed is false when src is returned as it was.
func Upgrade(src []byte) (dst []byte, changed bool, msg string, err error) {
	doc, err := config.Parse(src)
	if err != nil {
		return nil, false, "", fmt.Errorf("does not load: %v", err)
	}
	if doc == nil {
		doc = config.NewMap()
	}
	if m, ok := doc.(*config.Map); ok {
		if sv, has := m.Get("schema_version"); has {
			if n, ok := sv.(int64); ok && n >= 2 {
				return src, false, fmt.Sprintf("already schema_version %d; unchanged", n), nil
			}
		}
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		return nil, false, "", errors.New("does not validate as schema v1:\n  " + strings.Join(errs, "\n  "))
	}
	var root yaml.Node
	if err := yaml.Unmarshal(src, &root); err != nil {
		return nil, false, "", fmt.Errorf("does not load: %v", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		// A mapping is the validator's first check; an empty file is {} (R-VAL-2) and gets the key below.
		return insertKey(src), true, "added schema_version: 2 (the file had no key, so it was v1)", nil
	}
	m := root.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != "schema_version" {
			continue
		}
		v := m.Content[i+1]
		off, ok := byteOffset(src, v.Line, v.Column)
		if !ok || v.Kind != yaml.ScalarNode || v.Value != "1" || !bytes.HasPrefix(src[off:], []byte("1")) {
			return nil, false, "", errors.New("schema_version is not a plain 1; edit the line by hand")
		}
		dst = append(append(append([]byte(nil), src[:off]...), '2'), src[off+1:]...)
		return dst, true, "schema_version 1 -> 2", nil
	}
	return insertKey(src), true, "added schema_version: 2 (the file had no key, so it was v1)", nil
}

// insertKey puts `schema_version: 2` on the first line, or below a leading `---` document marker.
func insertKey(src []byte) []byte {
	line := []byte("schema_version: 2\n")
	if first, rest, ok := bytes.Cut(src, []byte("\n")); ok && string(bytes.TrimRight(first, " \t\r")) == "---" {
		return append(append(append([]byte(nil), first...), '\n'), append(line, rest...)...)
	}
	return append(line, src...)
}

// byteOffset maps a 1-based YAML line and rune column to a byte offset in src.
func byteOffset(src []byte, line, col int) (int, bool) {
	off := 0
	for l := 1; l < line; l++ {
		i := bytes.IndexByte(src[off:], '\n')
		if i < 0 {
			return 0, false
		}
		off += i + 1
	}
	rest := src[off:]
	for c := 1; c < col; c++ {
		if len(rest) == 0 {
			return 0, false
		}
		_, n := utf8.DecodeRune(rest)
		rest = rest[n:]
		off += n
	}
	return off, true
}

func runUpgrade(c *cli.Ctx, a *cli.Args) int {
	in := a.Str("file")
	if in == "" {
		return runBoxUpgrade(c, a)
	}
	st, err := os.Stat(in)
	if err != nil {
		return c.Failf("cannot read %s: %v", in, err)
	}
	src, err := os.ReadFile(in)
	if err != nil {
		return c.Failf("cannot read %s: %v", in, err)
	}
	dst, changed, msg, err := Upgrade(src)
	if err != nil {
		return c.Failf("%s: %v", in, err)
	}
	out := a.Str("out")
	if !changed {
		c.Printf("%s: %s\n", in, msg)
		return 0
	}
	if out == "" || out == in {
		if err := os.WriteFile(in+".bak", src, st.Mode().Perm()); err != nil {
			return c.Failf("cannot write backup: %v", err)
		}
		if err := os.WriteFile(in, dst, st.Mode().Perm()); err != nil {
			return c.Failf("cannot write %s: %v", in, err)
		}
		c.Printf("%s: %s (backup %s.bak)\n", in, msg, in)
		return 0
	}
	if err := os.WriteFile(out, dst, st.Mode().Perm()); err != nil {
		return c.Failf("cannot write %s: %v", out, err)
	}
	c.Printf("%s: %s, wrote %s (%s unchanged)\n", in, msg, out, in)
	return 0
}
