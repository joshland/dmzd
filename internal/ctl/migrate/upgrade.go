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

// upgradeSpec is `dmzctl migrate upgrade FILE [--out FILE]` (R-MIG-21).
func upgradeSpec() *cli.Spec {
	return &cli.Spec{Name: "upgrade", Root: cli.RootConfig, Help: "rewrite a schema v1 file as schema_version 2",
		Desc: "Changes the schema_version line of a v1 gateway.yml to 2 and nothing else (R-MIG-21): comments and layout stay. A file without the key gets `schema_version: 2` as its first line.\n" +
			"A file already at 2 is left alone. A file that does not validate is refused with the validator's errors. In place (default) the old file is kept as FILE.bak; with --out the input is not touched.",
		Args: []*cli.Arg{{Name: "file", N: cli.One, Help: "the gateway.yml to upgrade"}},
		Flags: []*cli.Flag{
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "write the upgraded file here instead of in place"},
		},
		Run: runUpgrade}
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
			if n, ok := sv.(int64); ok && n == 2 {
				return src, false, "already schema_version 2; unchanged", nil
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
