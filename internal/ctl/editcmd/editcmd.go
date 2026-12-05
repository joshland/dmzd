// SPDX-License-Identifier: GPL-2.0-only

// Package editcmd is `dmzctl edit node` (R-CFG-60, Q-CFG-11): edit node.yml, the one file a plain edit, an apply and a sync never write.
package editcmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

// Spec is the `edit` command; its one subcommand is `node`.
func Spec() *cli.Spec {
	return &cli.Spec{Name: "edit", Root: cli.RootYes, Help: "edit the node part of the configuration",
		Subs: []*cli.Spec{{
			Name: "node", Root: cli.RootYes, Help: "edit node.yml (hostname, wan, lan, ha) in $EDITOR, or replace it from FILE",
			Desc: "Edits node.yml, the part of the configuration that is true of this node only (R-CFG-58). The merged result is validated like any edit;\n" +
				"nothing is written when it is invalid. node.yml.bak keeps the previous file. With FILE, node.yml is replaced by FILE instead of opening $EDITOR.\n" +
				"The one-file layout (gateway.yml) has no node part: run `dmzctl upgrade` first.",
			Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the new node.yml (default: edit the present one in $EDITOR)"}},
			Flags: []*cli.Flag{
				{Names: []string{"--no-apply"}, Dest: "no-apply", Kind: cli.Bool, Help: "write node.yml but do not apply it"},
			},
			Run: runNode,
		}}}
}

func runNode(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	if !config.SplitLayout(path) {
		return c.Failf("%s has no node.yml beside it: the one-file layout has no node part (run `dmzctl upgrade` to split it)", path)
	}
	np := filepath.Join(filepath.Dir(path), config.NodeFile)
	old, err := os.ReadFile(np)
	if err != nil {
		return c.Failf("cannot read %s: %s", np, cli.ErrText(err))
	}
	var next []byte
	if f := a.Str("file"); f != "" {
		if next, err = os.ReadFile(f); err != nil {
			return c.Failf("cannot read %s: %s", f, cli.ErrText(err))
		}
	} else if next, err = viaEditor(c, old); err != nil {
		return c.Fail(err)
	}
	if string(next) == string(old) {
		c.Println("no change")
		return 0
	}
	shared, err := os.ReadFile(path)
	if err != nil {
		return c.Failf("cannot read %s: %s", path, cli.ErrText(err))
	}
	merged, err := config.Merge(next, shared) // a key in the wrong file, or in both, is refused here
	if err != nil {
		return c.Failf("%v", err)
	}
	doc, err := config.Parse(merged)
	if err != nil {
		return c.Failf("%s: invalid YAML: %v", np, err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		fmt.Fprintln(c.Stderr, "change rejected, config would be invalid:")
		for _, e := range errs {
			fmt.Fprintf(c.Stderr, "  - %s\n", e)
		}
		return 1
	}
	if err := config.AtomicWrite(np+".bak", old, 0o600); err != nil {
		return c.Failf("cannot write %s: %s", np+".bak", cli.ErrText(err))
	}
	if err := config.WriteFile(path, merged, 0o640, config.WriteOpts{NodeWritable: true}); err != nil {
		return c.Failf("cannot write %s: %s", np, cli.ErrText(err))
	}
	c.Println(np + " written")
	if a.Bool("no-apply") {
		c.Println("not applied (--no-apply); run `dmzctl apply` when ready")
		return 0
	}
	return cli.ApplyConfig(c, path, cli.ApplyOpts{})
}

// viaEditor lets the admin change data in $VISUAL or $EDITOR and returns the result.
func viaEditor(c *cli.Ctx, data []byte) ([]byte, error) {
	ed := c.Env("VISUAL")
	if ed == "" {
		ed = c.Env("EDITOR")
	}
	if ed == "" {
		return nil, cli.Errorf("no editor: set $EDITOR, or give the new node.yml as FILE")
	}
	tmp, err := os.CreateTemp("", "node-*.yml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	cmd := exec.Command("sh", "-c", ed+` "$1"`, "sh", tmp.Name())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, c.Stdout, c.Stderr
	if err := cmd.Run(); err != nil {
		return nil, cli.Errorf("the editor failed: %v", err)
	}
	return os.ReadFile(tmp.Name())
}
