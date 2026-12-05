// SPDX-License-Identifier: GPL-2.0-only

// Package diagram is `dmzctl diagram [FILE] [--format archify] [--out F]`: the Archify architecture JSON of a validated config
// (R-AI-6). The output holds no secret: it is built from the resolved model by internal/diagram.
package diagram

import (
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/diagram"
)

func init() { cli.Register(Spec()) }

// Spec is the `diagram` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "diagram", Root: cli.RootConfig, Help: "architecture diagram of the config (Archify JSON)",
		Desc: "dmzctl diagram [FILE] [--format archify] [--out F]: the architecture of the validated config as Archify JSON\n" +
			"(render it with the Archify tool, https://github.com/tt-a1i/archify). The output never holds a secret: no *_file path,\n" +
			"no password, no key. FILE defaults to the configured configuration.\n",
		Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the config to draw (default: the configured one)"}},
		Flags: []*cli.Flag{
			{Names: []string{"--format"}, Dest: "format", Kind: cli.String, Default: "archify", Choices: []string{"archify"},
				Help: "the output format (archify: the architecture JSON)"},
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "F", Help: "write to F (0644) instead of stdout"},
		},
		Run: run,
	}
}

func run(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	if f := a.Str("file"); f != "" {
		path = f
	}
	m, err := ctlnet.LoadModelAt(path)
	if err != nil {
		return c.Fail(err)
	}
	b, err := diagram.Marshal(diagram.FromModel(m))
	if err != nil {
		return c.Fail(err)
	}
	out := a.Str("out")
	if out == "" {
		if _, err := c.Stdout.Write(b); err != nil {
			return c.Fail(err)
		}
		return 0
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return c.Fail(cli.Errorf("cannot write %s: %s", out, ctlnet.Errno(err)))
	}
	if err := os.Chmod(out, 0o644); err != nil {
		return c.Fail(cli.Errorf("cannot write %s: %s", out, ctlnet.Errno(err)))
	}
	c.Printf("wrote %s (%d bytes)\n", out, len(b))
	return 0
}
