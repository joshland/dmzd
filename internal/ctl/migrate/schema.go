// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// The configuration's schema migrations (R-MIG-28, Q-CFG-19). schema_version is a running serial (R-CFG-68): each layout change takes the next number
// and one step that moves a box from the number before it. A step is automatic (dmzctl may do it alone: the configuration is the same afterwards, only
// its keys are in other places) or manual (the admin chooses: the step names the command). `dmzctl migrate upgrade` lists and runs them; the
// package's post-upgrade runs the automatic ones (--auto); the doctor's config.upgrade row and GET /v1/config/migrations list them.

// Step is one pending migration of the box's configuration.
type Step struct {
	ID          string `json:"id"`                // "split", "links", "schema-3"
	What        string `json:"what"`              // one line for the admin
	Automatic   bool   `json:"automatic"`         // dmzctl may run it alone
	Requirement string `json:"requirement"`       // the R-id that defines the layout it moves to
	Command     string `json:"command,omitempty"` // a manual step: the command the admin runs
}

// ErrNoConfig is Pending on a box without a configuration (a fresh install): nothing to migrate.
var ErrNoConfig = errors.New("no configuration")

// MigrationLog is where every applied step is recorded, one line each (below $DMZ_ROOT).
const MigrationLog = "/var/lib/dmz/migrations.log"

// schemaOf is a document's schema_version: absent is 1; a value that is not an integer is an error.
func schemaOf(doc []byte) (int64, error) {
	v, err := config.Parse(doc)
	if err != nil {
		return 0, err
	}
	m, ok := v.(*config.Map)
	if !ok {
		return 1, nil
	}
	sv, has := m.Get("schema_version")
	if !has {
		return 1, nil
	}
	n, ok := sv.(int64)
	if !ok {
		return 0, fmt.Errorf("schema_version is not an integer: %v", sv)
	}
	return n, nil
}

func newer(file string, n int64) error {
	return fmt.Errorf("%s has schema_version %d, the schema of a newer dmzd; this one reads up to %d: upgrade dmzd (R-CFG-68)", file, n, config.SchemaLatest)
}

// Pending lists the steps the configuration at path (dmzd.yml of the split layout, or a gateway.yml) still needs, in the order they run. A file
// written by a newer dmzd is an error: nothing here may touch it.
func Pending(path string) ([]Step, error) {
	dir := filepath.Dir(path)
	np, mp, lp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile), filepath.Join(dir, config.LegacyFile)
	if _, err := os.Stat(np); err != nil {
		src, err := os.ReadFile(lp)
		if err != nil {
			return nil, fmt.Errorf("%w: neither %s nor %s", ErrNoConfig, np, lp)
		}
		n, err := schemaOf(src)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", lp, err)
		}
		if n > config.SchemaLatest {
			return nil, newer(lp, n)
		}
		return []Step{
			{ID: "split", Automatic: true, Requirement: "R-CFG-61", What: fmt.Sprintf("%s becomes node.yml and dmzd.yml (schema 1 is raised to 2 first)", lp)},
			{ID: "schema-3", Automatic: true, Requirement: "R-CFG-68", What: "the pair's keys move to dmzd.yml (ha_shared, the zones) and both files say schema_version: 3"},
		}, nil
	}
	node, err := os.ReadFile(np)
	if err != nil {
		return nil, err
	}
	main, err := os.ReadFile(mp)
	if err != nil {
		return nil, err
	}
	nn, err := schemaOf(node)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", np, err)
	}
	mn, err := schemaOf(main)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", mp, err)
	}
	for _, f := range []struct {
		p string
		n int64
	}{{np, nn}, {mp, mn}} {
		if f.n > config.SchemaLatest {
			return nil, newer(f.p, f.n)
		}
	}
	var steps []Step
	if hasTopKey(main, config.LinksKey) {
		steps = append(steps, Step{ID: "links", Automatic: false, Requirement: "R-CLI-123", Command: "dmzctl links legacy",
			What: fmt.Sprintf("%s still has links: this node's, or copied from the other node? `dmzctl links legacy` shows them and moves or drops them", mp)})
	}
	moves, err := movesPending(node, main)
	if err != nil {
		return nil, err
	}
	if moves || nn < 3 || mn < 3 {
		what := "both files say schema_version: 3"
		if moves {
			what = "the pair's keys move from node.yml to dmzd.yml (ha_shared, the zones' settings, the HA timing) and " + what
		}
		steps = append(steps, Step{ID: "schema-3", Automatic: true, Requirement: "R-CFG-68", What: what})
	}
	return steps, nil
}

func hasTopKey(doc []byte, key string) bool {
	v, err := config.Parse(doc)
	if err != nil {
		return false
	}
	m, ok := v.(*config.Map)
	if !ok {
		return false
	}
	_, has := m.Get(key)
	return has
}

// movesPending is whether a split of the merged files would change node.yml (a key node.yml still holds belongs to dmzd.yml now).
func movesPending(node, main []byte) (bool, error) {
	if nn, e1 := schemaOf(node); e1 == nil {
		if mn, e2 := schemaOf(main); e2 == nil && nn != mn { // an interrupted stamp: merge them at the lower number
			low := min(nn, mn)
			node, main = withSchema(node, low), withSchema(main, low)
		}
	}
	merged, err := config.Merge(node, main)
	if err != nil {
		return false, err
	}
	n2, _, err := config.Split(merged)
	if err != nil {
		return false, err
	}
	a, e1 := config.Parse(node)
	b, e2 := config.Parse(n2)
	if e1 != nil || e2 != nil {
		return false, errors.Join(e1, e2)
	}
	strip := func(v any) any {
		if m, ok := v.(*config.Map); ok {
			c := config.Clone(m).(*config.Map)
			c.Delete("schema_version")
			return c
		}
		return v
	}
	return config.Canonical(strip(a)) != config.Canonical(strip(b)), nil
}

// withSchema is doc with its schema_version line set to n, comments and layout kept (n 0: doc as it is), so that two files that disagree (an
// interrupted stamp) merge.
func withSchema(doc []byte, n int64) []byte {
	if n == 0 {
		return doc
	}
	out, err := setSchema(doc, n)
	if err != nil {
		return doc
	}
	return out
}

// setSchema returns src with schema_version n: the value of the line is replaced (comments and layout stay), or, without the key, a line is put
// below the comment lines that open the file.
func setSchema(src []byte, n int64) ([]byte, error) {
	val := strconv.FormatInt(n, 10)
	var root yaml.Node
	if err := yaml.Unmarshal(src, &root); err != nil {
		return nil, err
	}
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 && root.Content[0].Kind == yaml.MappingNode {
		m := root.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value != "schema_version" {
				continue
			}
			v := m.Content[i+1]
			off, ok := byteOffset(src, v.Line, v.Column)
			if !ok || v.Kind != yaml.ScalarNode || !bytes.HasPrefix(src[off:], []byte(v.Value)) {
				return nil, errors.New("schema_version is not a plain number; edit the line by hand")
			}
			return append(append(append([]byte(nil), src[:off]...), val...), src[off+len(v.Value):]...), nil
		}
	}
	head := config.KeepHead(src, nil)
	return append(append(append([]byte(nil), head...), "schema_version: "+val+"\n"...), src[len(head):]...), nil
}

// Apply runs the pending steps in order until none is left or a manual one is next (it is returned in stop, not run). Each step is recomputed after
// the one before it. done lists what ran.
func Apply(c *cli.Ctx, path string) (done []Step, stop *Step, err error) {
	for range 5 { // split, schema-3: never more than a few
		steps, err := Pending(path)
		if err != nil {
			return done, nil, err
		}
		if len(steps) == 0 {
			return done, nil, nil
		}
		s := steps[0]
		if !s.Automatic {
			return done, &s, nil
		}
		switch s.ID {
		case "split":
			err = SplitLegacy(c, filepath.Dir(path), false)
			path = filepath.Join(filepath.Dir(path), config.MainFile)
		case "schema-3":
			err = toSchema3(c, path)
		default:
			err = fmt.Errorf("unknown step %s", s.ID)
		}
		if err != nil {
			return done, nil, fmt.Errorf("%s: %v (the step before it, if any, is kept; nothing of this one was changed)", s.ID, err)
		}
		logStep(c, s)
		done = append(done, s)
	}
	return done, nil, errors.New("the steps do not settle: run `dmzctl migrate upgrade --check` and report it")
}

// toSchema3 is the step to schema 3 on a split box: the keys move (Resplit, R-CFG-66 R-CFG-67), then both files get schema_version: 3, the merged
// document checked the same and valid before anything is written.
func toSchema3(c *cli.Ctx, path string) error {
	dir := filepath.Dir(path)
	np := filepath.Join(dir, config.NodeFile)
	node, err := os.ReadFile(np)
	if err != nil {
		return err
	}
	main, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if moves, err := movesPending(node, main); err != nil {
		return err
	} else if moves {
		if err := Resplit(c, path, false); err != nil {
			return err
		}
		if node, err = os.ReadFile(np); err != nil {
			return err
		}
		if main, err = os.ReadFile(path); err != nil {
			return err
		}
	}
	n3, err := setSchema(node, 3)
	if err != nil {
		return fmt.Errorf("%s: %v", np, err)
	}
	m3, err := setSchema(main, 3)
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	before, err := config.Merge(withSchema(node, 3), withSchema(main, 3))
	if err != nil {
		return err
	}
	after, err := config.Merge(n3, m3)
	if err != nil {
		return err
	}
	a, e1 := config.Parse(before)
	b, e2 := config.Parse(after)
	if e1 != nil || e2 != nil || config.Canonical(a) != config.Canonical(b) {
		return errors.New("the stamped files do not merge to the same document: nothing was changed")
	}
	if errs := validate.Validate(b); len(errs) > 0 {
		return fmt.Errorf("the configuration does not validate as schema 3, nothing was changed:\n  %s", strings.Join(errs, "\n  "))
	}
	day := c.Now().Format("20060102")
	for _, f := range []struct {
		p   string
		old []byte
	}{{np, node}, {path, main}} {
		if _, err := os.Stat(f.p + ".bak-" + day); err != nil { // Resplit kept today's already: that one is the original
			if err := config.AtomicWrite(f.p+".bak-"+day, f.old, 0o600); err != nil {
				return err
			}
		}
	}
	mode := func(p string) os.FileMode {
		if st, err := os.Stat(p); err == nil {
			return st.Mode().Perm()
		}
		return 0o640
	}
	if err := config.AtomicWrite(path, m3, mode(path)); err != nil {
		return err
	}
	if err := config.AtomicWrite(np, n3, mode(np)); err != nil {
		_ = config.AtomicWrite(path, main, mode(path))
		return err
	}
	c.Printf("%s and %s: schema_version 3 (R-CFG-68); the configuration is unchanged\n", np, path)
	return nil
}

func logStep(c *cli.Ctx, s Step) {
	p := c.RP(MigrationLog)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s %s: %s\n", c.Now().UTC().Format(time.RFC3339), s.ID, s.Requirement, s.What)
}
