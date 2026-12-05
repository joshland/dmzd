// SPDX-License-Identifier: GPL-2.0-only

package secret

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// R-SEC-41 (Q-SEC-3): every secret file lives directly in the directory of its kind. `dmzctl secret migrate` (also `dmzctl secrets migrate`) is what the
// package scriptlets run at install and upgrade: it moves the flat files of the old layout, keeping mode and owner, makes the directories (0700; /etc/dmz/ha 0750, secretfiles.DirMode), and
// rewrites the paths in gateway.yml. It is idempotent: a second run finds nothing to do.

// Result is what one Migrate run did, line by line (no content of any secret).
type Result struct {
	Moved    []string // "old -> new"
	Rewrote  []string // "key: old -> new" (the config text changed)
	Notes    []string // nothing to do for it, or it was done already
	Problems []string // left for the operator: a conflict, a path that is not one of the old flat names, a value that cannot be edited in place
}

// Changed reports whether the run moved a file or edited the config.
func (r Result) Changed() bool { return len(r.Moved) > 0 || len(r.Rewrote) > 0 }

// pathRef is one secret-file scalar in the config text.
type pathRef struct {
	key, pattern, path string
	node               *yaml.Node
}

// Migrate moves the old flat secret files that the config at cfgPath names and rewrites those paths in it. fsys is the file system (OSFS under DMZ_ROOT, MemFS in
// tests); cfgPath is a path in fsys.
//
// With the split layout (cfgPath is a dmzd.yml and a node.yml lies beside it, R-CFG-58) both files are migrated, each in place: ha.sync_key_file is in node.yml.
func Migrate(fsys apply.FS, cfgPath string) (Result, error) {
	dir := cfgPath[:strings.LastIndex(cfgPath, "/")+1]
	if cfgPath == dir+config.MainFile {
		if _, err := fsys.Lstat(dir + config.NodeFile); err == nil {
			var all Result
			for _, f := range []string{dir + config.NodeFile, cfgPath} {
				r, err := migrateFile(fsys, f)
				all.Moved = append(all.Moved, r.Moved...)
				all.Rewrote = append(all.Rewrote, r.Rewrote...)
				all.Notes = append(all.Notes, r.Notes...)
				all.Problems = append(all.Problems, r.Problems...)
				if err != nil {
					return all, err
				}
			}
			return all, nil
		}
	}
	return migrateFile(fsys, cfgPath)
}

func migrateFile(fsys apply.FS, cfgPath string) (Result, error) {
	var res Result
	text, err := fsys.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			res.Notes = append(res.Notes, cfgPath+" does not exist: nothing to migrate")
			return res, nil
		}
		return res, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return res, fmt.Errorf("%s: invalid YAML: %v", cfgPath, err)
	}
	var refs []pathRef
	if len(doc.Content) == 1 {
		for _, e := range secretfiles.Table {
			collect(doc.Content[0], strings.Split(e.Pattern, "."), "", e.Pattern, &refs)
		}
	}
	type edit struct {
		ref pathRef
		to  string
	}
	var edits []edit
	moves := map[string]string{} // old -> new, one move per file
	for _, r := range refs {
		if secretfiles.Confine(r.pattern, r.path) == "" {
			continue // already where it belongs
		}
		to, ok := secretfiles.Legacy(r.pattern, r.path)
		if !ok {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %s is not in the directory of its kind and is not one of the old flat names: move it into place by hand and edit %s", r.key, r.path, cfgPath))
			continue
		}
		if prev, dup := moves[r.path]; dup && prev != to {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %s is used by more than one kind of key: split it by hand", r.key, r.path))
			continue
		}
		moves[r.path] = to
		edits = append(edits, edit{r, to})
	}
	// 1. the files
	olds := make([]string, 0, len(moves))
	for o := range moves {
		olds = append(olds, o)
	}
	sort.Strings(olds)
	blocked := map[string]bool{}
	for _, old := range olds {
		moved, note, problem := moveFile(fsys, old, moves[old])
		switch {
		case problem != "":
			res.Problems = append(res.Problems, problem)
			blocked[old] = true
		case moved:
			res.Moved = append(res.Moved, old+" -> "+moves[old])
		case note != "":
			res.Notes = append(res.Notes, note)
		}
	}
	// 2. the paths in the config, in place: only the scalar's own text changes
	lines := strings.Split(string(text), "\n")
	sort.Slice(edits, func(i, j int) bool { // from the end, so the columns of the earlier ones hold
		a, b := edits[i].ref.node, edits[j].ref.node
		if a.Line != b.Line {
			return a.Line > b.Line
		}
		return a.Column > b.Column
	})
	for _, e := range edits {
		if blocked[e.ref.path] {
			continue
		}
		n := e.ref.node
		if n.Line < 1 || n.Line > len(lines) {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: cannot find the value in %s: edit it by hand to %s", e.ref.key, cfgPath, e.to))
			continue
		}
		line := []rune(lines[n.Line-1])
		start := n.Column - 1
		old := []rune(e.ref.path)
		var q []rune // the quote around the value, if any
		switch n.Style {
		case yaml.DoubleQuotedStyle:
			q = []rune{'"'}
		case yaml.SingleQuotedStyle:
			q = []rune{'\''}
		case 0:
		default:
			start = -1
		}
		want := append(append(append([]rune{}, q...), old...), q...)
		if start < 0 || start+len(want) > len(line) || string(line[start:start+len(want)]) != string(want) {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: the value is written in a form that cannot be edited in place: edit it by hand to %s", e.ref.key, e.to))
			continue
		}
		rep := append(append(append([]rune{}, q...), []rune(e.to)...), q...)
		line = append(line[:start], append(rep, line[start+len(want):]...)...)
		lines[n.Line-1] = string(line)
		res.Rewrote = append(res.Rewrote, fmt.Sprintf("%s: %s -> %s", e.ref.key, e.ref.path, e.to))
	}
	if len(res.Rewrote) > 0 {
		sort.Strings(res.Rewrote)
		if err := rewriteConfig(fsys, cfgPath, []byte(strings.Join(lines, "\n"))); err != nil {
			return res, err
		}
	}
	return res, nil
}

// rewriteConfig replaces the file by write-and-rename (a crash leaves the old or the new text) and gives the new file the old mode and owner.
func rewriteConfig(fsys apply.FS, path string, data []byte) error {
	st, err := fsys.Lstat(path)
	if err != nil {
		return err
	}
	if st.IsLink {
		return fmt.Errorf("%s is a symbolic link: edit the file it points to", path)
	}
	if err := fsys.WriteDurable(path, data, st.Mode); err != nil {
		return fmt.Errorf("writing %s: %v", path, err)
	}
	if err := fsys.Chmod(path, st.Mode); err != nil {
		return err
	}
	if st.Owner != "" || st.Group != "" {
		if err := fsys.Chown(path, st.Owner, st.Group); err != nil {
			return err
		}
	}
	return nil
}

// moveFile moves old to new (a rename: mode and owner stay) and makes the directory of new with secretfiles.DirMode (0700; /etc/dmz/ha 0750). It reports moved, a note when there was nothing to move,
// or a problem when it did nothing and the path in the config must stay.
func moveFile(fsys apply.FS, old, to string) (moved bool, note, problem string) {
	oldSt, oldErr := fsys.Lstat(old)
	newSt, newErr := fsys.Lstat(to)
	switch {
	case oldErr != nil && !errors.Is(oldErr, fs.ErrNotExist):
		return false, "", fmt.Sprintf("%s: %v", old, oldErr)
	case oldErr != nil: // nothing at the old path
		if newErr == nil {
			return false, fmt.Sprintf("%s is in place already", to), ""
		}
		return false, fmt.Sprintf("%s does not exist (nor %s): the config path is rewritten, create the secret there (dmzctl secret generate | set)", old, to), ""
	case oldSt.IsDir:
		return false, "", fmt.Sprintf("%s is a directory: not moved", old)
	}
	if newErr == nil {
		a, errA := fsys.ReadFile(old)
		b, errB := fsys.ReadFile(to)
		if errA == nil && errB == nil && bytes.Equal(a, b) && !oldSt.IsLink && !newSt.IsLink {
			if err := fsys.Remove(old); err != nil {
				return false, "", fmt.Sprintf("%s: %v", old, err)
			}
			return true, "", ""
		}
		return false, "", fmt.Sprintf("%s and %s both exist and differ: nothing moved, nothing rewritten for it; keep the one that is right in %s", old, to, to)
	}
	if !errors.Is(newErr, fs.ErrNotExist) {
		return false, "", fmt.Sprintf("%s: %v", to, newErr)
	}
	dir := to[:strings.LastIndex(to, "/")]
	if _, err := fsys.Lstat(dir); err != nil {
		if err := fsys.MkdirMode(dir, secretfiles.DirMode(dir)); err != nil {
			return false, "", fmt.Sprintf("%s: %v", dir, err)
		}
	}
	if err := fsys.Rename(old, to); err != nil {
		return false, "", fmt.Sprintf("%s: %v", old, err)
	}
	return true, "", ""
}

// collect walks the YAML tree along a Table pattern and gathers the scalars.
func collect(n *yaml.Node, segs []string, key, pattern string, out *[]pathRef) {
	if len(segs) == 0 {
		if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && n.Value != "" {
			*out = append(*out, pathRef{key: key, pattern: pattern, path: n.Value, node: n})
		}
		return
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	name, list := strings.CutSuffix(segs[0], "[]")
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != name {
			continue
		}
		v := n.Content[i+1]
		k := name
		if key != "" {
			k = key + "." + name
		}
		if !list {
			collect(v, segs[1:], k, pattern, out)
			continue
		}
		if v.Kind != yaml.SequenceNode {
			continue
		}
		for j, item := range v.Content {
			collect(item, segs[1:], fmt.Sprintf("%s[%d]", k, j), pattern, out)
		}
	}
}

func runMigrate(c *cli.Ctx, a *cli.Args) int {
	cfg := c.ConfigPath(a)
	root := strings.TrimRight(c.Root(), "/")
	virt := cfg
	if root != "" && strings.HasPrefix(cfg, root+"/") {
		virt = strings.TrimPrefix(cfg, root)
	}
	fsys := apply.OSFS{Root: root, NoChown: os.Geteuid() != 0}
	res, err := Migrate(fsys, virt)
	if err != nil {
		return c.Fail(err)
	}
	for _, l := range res.Moved {
		c.Println("moved   ", l)
	}
	for _, l := range res.Rewrote {
		c.Println("rewrote ", l)
	}
	for _, l := range res.Notes {
		c.Println("note    ", l)
	}
	for _, l := range res.Problems {
		fmt.Fprintln(c.Stderr, "dmzctl: secret migrate:", l)
	}
	if !res.Changed() && len(res.Problems) == 0 {
		c.Println("secret files: already in the per-kind directories; nothing to do")
	} else if res.Changed() {
		c.Println("apply the config again (dmzctl apply) to re-render what names the new paths (OSPF key includes)")
	}
	if len(res.Problems) > 0 {
		return 1
	}
	return 0
}
