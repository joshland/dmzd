// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() {
	cli.AutoSplit = func(c *cli.Ctx, dir string) error { return SplitLegacy(c, dir, false) }
}

// splitSpec is `dmzctl migrate split` (R-CFG-61, Q-CFG-11).
func splitSpec() *cli.Spec {
	return &cli.Spec{Name: "split", Root: cli.RootConfig, Help: "split a one-file gateway.yml into node.yml and dmzd.yml (on a split box: put every key in its file again)",
		Desc: "Splits the box's gateway.yml into node.yml (hostname, wan, lan, ha: this node only) and dmzd.yml (everything else), comments kept (R-CFG-61).\n" +
			"On a box that is split already, splits node.yml and dmzd.yml again so every key is in the file that owns it now (R-CFG-66: ha's VIPs, vrid and\n" +
			"secrets to dmzd.yml's ha_shared); the configuration is unchanged and the old files are kept as FILE.bak-DATE.\n" +
			"A schema 1 file is raised to 2 first. A restore point is taken, the merged result is checked against the original and validated, the old file is kept\n" +
			"as gateway.yml.bak-DATE, and it is removed only after both new files are written. --dry-run prints the two files and changes nothing.",
		Flags: []*cli.Flag{{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "print the two files; change nothing"}},
		Run:   runSplit}
}

func runSplit(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	if config.SplitLayout(path) { // R-CFG-66: a split box whose files hold a key in the old place (ha's shared part in node.yml) is split again
		if err := Resplit(c, path, a.Bool("dry-run")); err != nil {
			return c.Failf("%v", err)
		}
		return 0
	}
	if filepath.Base(path) != config.LegacyFile {
		c.Printf("%s: nothing to split (the split layout is in force, or the file is not a %s)\n", path, config.LegacyFile)
		return 0
	}
	if err := SplitLegacy(c, filepath.Dir(path), a.Bool("dry-run")); err != nil {
		return c.Failf("%v", err)
	}
	return 0
}

// SplitLegacy is R-CFG-61 on dir/gateway.yml. A failed step leaves gateway.yml as it was.
func SplitLegacy(c *cli.Ctx, dir string, dryRun bool) error {
	legacy := filepath.Join(dir, config.LegacyFile)
	src, err := os.ReadFile(legacy)
	if err != nil {
		return fmt.Errorf("cannot read %s: %v", legacy, err)
	}
	if _, err := os.Stat(filepath.Join(dir, config.NodeFile)); err == nil {
		return fmt.Errorf("%s already exists: the box is split, and %s is left alone", filepath.Join(dir, config.NodeFile), legacy)
	}
	if up, changed, _, err := Upgrade(src); err != nil {
		return fmt.Errorf("%s: %v", legacy, err)
	} else if changed {
		src = up
	}
	node, shared, err := config.Split(src)
	if err != nil {
		return fmt.Errorf("%s: %v", legacy, err)
	}
	merged, err := config.Merge(node, shared)
	if err != nil {
		return err
	}
	want, e1 := config.Parse(src)
	got, e2 := config.Parse(merged)
	if e1 != nil || e2 != nil || config.Canonical(want) != config.Canonical(got) {
		return errors.New("the split does not merge back to the original document: nothing was changed")
	}
	if errs := validate.Validate(got); len(errs) > 0 {
		return fmt.Errorf("%s does not validate, nothing was changed:\n  %s", legacy, joinLines(errs))
	}
	if dryRun {
		c.Printf("# %s\n%s\n# %s\n%s", config.NodeFile, node, config.MainFile, shared)
		fmt.Fprintln(c.Stderr, "dry run: nothing was written or changed.")
		return nil
	}
	restorepoint.Safe(c.Root(), "install", c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55
	np, mp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
	if err := config.AtomicWrite(np, node, 0o640); err != nil {
		return err
	}
	if err := config.AtomicWrite(mp, shared, 0o640); err != nil {
		_ = os.Remove(np)
		return err
	}
	bak := legacy + ".bak-" + c.Now().Format("20060102")
	if err := os.Rename(legacy, bak); err != nil { // the backup and the removal in one step: the old file is gone only once it is kept
		_ = os.Remove(np)
		_ = os.Remove(mp)
		return fmt.Errorf("cannot keep %s as %s: %v (nothing was changed)", legacy, bak, err)
	}
	c.Printf("split %s into %s and %s (the old file is kept as %s)\n", legacy, np, mp, bak)
	return nil
}

// Resplit is R-CFG-66 on a split box: node.yml and dmzd.yml are merged and split again, so every key goes to the file that owns it now (the shared part of
// ha from node.yml to dmzd.yml's ha_shared, and the HA timing and zones' dhcp the same way). The merged document is unchanged (checked); each old file
// is kept as FILE.bak-DATE. A links: left in dmzd.yml is not moved here: `dmzctl links legacy` settles it (R-CLI-123), since a dmzd.yml copied from the
// other node carries that node's links.
func Resplit(c *cli.Ctx, path string, dryRun bool) error {
	dir := filepath.Dir(path)
	np := filepath.Join(dir, config.NodeFile)
	oldNode, err := os.ReadFile(np)
	if err != nil {
		return err
	}
	oldMain, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if md, err := config.Parse(oldMain); err == nil {
		if m, ok := md.(*config.Map); ok {
			if _, has := m.Get(config.LinksKey); has {
				return fmt.Errorf("%s has links: (another node's, if it was copied): `dmzctl links legacy` settles them first", path)
			}
		}
	}
	merged, err := config.Merge(oldNode, oldMain)
	if err != nil {
		return err
	}
	node, shared, err := config.Split(merged)
	if err != nil {
		return err
	}
	node, shared = config.KeepHead(oldNode, node), config.KeepHead(oldMain, shared) // the comments the admin wrote at the top of each file
	again, err := config.Merge(node, shared)
	if err != nil {
		return err
	}
	want, e1 := config.Parse(merged)
	got, e2 := config.Parse(again)
	if e1 != nil || e2 != nil || config.Canonical(want) != config.Canonical(got) {
		return errors.New("the split does not merge back to the same document: nothing was changed")
	}
	on, e1 := config.Parse(oldNode)
	nn, e2 := config.Parse(node)
	if e1 == nil && e2 == nil && config.Canonical(on) == config.Canonical(nn) {
		c.Printf("%s and %s: every key is in its file already, nothing to move\n", np, path)
		return nil
	}
	if dryRun {
		fmt.Fprint(c.Stdout, cli.UnifiedDiff(string(oldNode), string(node), np, "proposed", 3))
		fmt.Fprint(c.Stdout, cli.UnifiedDiff(string(oldMain), string(shared), path, "proposed", 3))
		fmt.Fprintln(c.Stderr, "dry run: nothing was written or changed.")
		return nil
	}
	restorepoint.Safe(c.Root(), "install", c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55
	day := c.Now().Format("20060102")
	for _, f := range []struct {
		path string
		old  []byte
	}{{np, oldNode}, {path, oldMain}} {
		if err := config.AtomicWrite(f.path+".bak-"+day, f.old, 0o600); err != nil {
			return err
		}
	}
	mode := func(p string) os.FileMode {
		if st, err := os.Stat(p); err == nil {
			return st.Mode().Perm()
		}
		return 0o640
	}
	if err := config.AtomicWrite(path, shared, mode(path)); err != nil {
		return err
	}
	if err := config.AtomicWrite(np, node, mode(np)); err != nil {
		_ = config.AtomicWrite(path, oldMain, mode(path))
		return err
	}
	c.Printf("split %s and %s again: the pair's shared keys are in %s now (the old files are kept as .bak-%s); the configuration is unchanged\n", np, path, path, day)
	return nil
}

func joinLines(l []string) string {
	out := ""
	for i, s := range l {
		if i > 0 {
			out += "\n  "
		}
		out += s
	}
	return out
}
