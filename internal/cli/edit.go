// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// EditHeader starts every config the tools write (R-CLI-6 step 7).
const EditHeader = "# Managed by dmz-setup / dmzctl. Comments are not preserved on rewrite.\n"

// ToYAML converts a loaded value for the emitter.
func ToYAML(v any) any {
	switch x := v.(type) {
	case *config.Map:
		m := make(pyyaml.Map, 0, x.Len())
		for _, k := range x.Keys() {
			val, _ := x.Get(k)
			m = append(m, pyyaml.KV{K: k, V: ToYAML(val)})
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = ToYAML(e)
		}
		return l
	case config.Timestamp:
		return pyyaml.Plain(string(x))
	case *big.Int:
		return x
	}
	return v
}

// Dump is the text the tools write for a config: the header and a block-style dump with keys in insertion order.
func Dump(doc any) (text string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("cannot write the config as YAML: %v", p)
		}
	}()
	return EditHeader + pyyaml.Dump(ToYAML(doc)), nil
}

// EditOpts are the options every editing command shares (R-CLI-6).
type EditOpts struct {
	DryRun  bool
	NoApply bool
}

// EditFlags are the flags every editing command has.
func EditFlags() []*Flag {
	return []*Flag{
		{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: Bool, Help: "show the change as a diff and write nothing"},
		{Names: []string{"--no-apply"}, Dest: "no-apply", Kind: Bool, Help: "write the config but do not apply it"},
	}
}

// EditOptsOf reads the shared flags.
func EditOptsOf(a *Args) EditOpts {
	return EditOpts{DryRun: a.Bool("dry-run"), NoApply: a.Bool("no-apply")}
}

// Mutation changes a deep copy of the config and returns the summary line to print (R-CLI-6 step 2). A refusal is a UserError.
type Mutation func(cfg *config.Map) (summary string, err error)

// LoadConfig reads gateway.yml for editing (R-CLI-6 step 1): an empty file is {}.
func LoadConfig(path string) (*config.Map, error) {
	b, err := config.ReadFile(path) // R-CFG-59: the merged document when node.yml lies beside a dmzd.yml
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, Errorf("cannot read %s: %s", path, strerror(pe.Err))
		}
		return nil, Errorf("cannot read %s: %v", path, err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		return nil, Errorf("%s: invalid YAML: %v", path, err)
	}
	if doc == nil {
		return config.NewMap(), nil
	}
	m, ok := doc.(*config.Map)
	if !ok {
		return nil, Errorf("%s: config must be a YAML mapping", path)
	}
	return m, nil
}

// strerror is the text of an errno as Python's strerror prints it (capitalised, no "errno" words).
func strerror(err error) string {
	s := err.Error()
	if len(s) > 0 {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

// Edit runs the pipeline of R-CLI-6 for one change and returns the exit status. It never rewrites node.yml (R-CFG-60).
func Edit(c *Ctx, a *Args, mut Mutation) int {
	return edit(c, a, mut, false)
}

// EditNode is Edit for a command whose change may be a node key (R-CFG-60, Q-CFG-14: `dmzctl addr`): node.yml is rewritten with the rest, through the
// daemon at the confirm, so a rolled-back change leaves it as it was.
func EditNode(c *Ctx, a *Args, mut Mutation) int {
	return edit(c, a, mut, true)
}

func edit(c *Ctx, a *Args, mut Mutation, nodeWritable bool) int {
	opts := EditOptsOf(a)
	if !opts.DryRun { // R-CLI-57
		if err := managed.Refuse(c.Root(), "edit"); err != nil {
			return c.Fail(err)
		}
	}
	path := c.ConfigPath(a)
	cur, err := LoadConfig(path)
	if err != nil {
		return c.Fail(err)
	}
	next := config.Clone(cur).(*config.Map)
	summary, err := mut(next)
	if err != nil {
		return c.Fail(err)
	}
	if errs := validate.Validate(next); len(errs) > 0 {
		// R-VAL-14: an edit validates the result first
		fmt.Fprintln(c.Stderr, "change rejected, config would be invalid:")
		for _, e := range errs {
			fmt.Fprintf(c.Stderr, "  - %s\n", e)
		}
		return 1
	}
	oldText, err := Dump(cur)
	if err != nil {
		return c.Fail(err)
	}
	newText, err := Dump(next)
	if err != nil {
		return c.Fail(err)
	}
	if newText == oldText {
		c.Println("no change")
		return 0
	}
	if msg := c.rulesetCheck(next); msg != "" {
		fmt.Fprintln(c.Stderr, "change rejected, the ruleset it renders does not load:")
		fmt.Fprintf(c.Stderr, "  %s\n", msg)
		return 1
	}
	if opts.DryRun {
		fmt.Fprint(c.Stdout, UnifiedDiff(oldText, newText, "current", "proposed", 3))
		return 0
	}
	if !opts.NoApply {
		// Q-APPLY-10 option A: with the daemon running the edit is applied through it, under the rollback timer. The file is written by the daemon when the apply
		// is confirmed, so a rolled-back edit leaves gateway.yml as it was (Q-DNS-9).
		d, derr := viaDaemon(c, path, ApplyOpts{})
		if derr != nil {
			return c.Fail(derr)
		}
		if d != nil {
			if summary != "" {
				c.Println(summary)
			}
			return ApplyThroughDaemon(c, d, newText, true, ApplyOpts{ConfirmNow: c.Env("DMZ_CONFIRM_NOW") != "", Keep: c.AskKeep, NodeWritable: nodeWritable})
		}
	}
	if err := writeConfigOpts(path, newText, oldFileBytes(path), nodeWritable); err != nil {
		return c.Fail(err)
	}
	if summary != "" {
		c.Println(summary)
	}
	if opts.NoApply {
		c.Println("not applied (--no-apply); run `dmzctl apply` when ready")
		return 0
	}
	return ApplyConfig(c, path, ApplyOpts{})
}

func oldFileBytes(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return b
}

// rulesetCheck is SR-007 (R-CLI-6 step 5): the main ruleset of the new config must load. It returns the first line of nft's complaint,
// or "" when it loads, when nft cannot be run, or when the failure is lack of permission.
func (c *Ctx) rulesetCheck(cfg *config.Map) string {
	m, err := model.Resolve(cfg)
	if err != nil {
		return ""
	}
	hooverlay.Attach(m, c.RP)
	distro.Attach(m, c.RP)
	p := render.Render(m)
	f := p.File("/etc/dmz/nftables.nft")
	if f == nil {
		return ""
	}
	// R-SEC-7, R-FW-3: every edit checks the rendered ruleset with nft -c before gateway.yml is written
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"nft", "-c", "-f", "-"}, Stdin: f.Content})
	if r.Err == nil {
		return ""
	}
	var ee *ExitError
	if !errors.As(r.Err, &ee) {
		return "" // nft cannot be run at all
	}
	if strings.Contains(r.Stderr, "Operation not permitted") {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(r.Stderr), "\n", 2)[0])
	if line == "" {
		line = fmt.Sprintf("nft exited with status %d", r.Code)
	}
	return line
}

// writeConfig writes <path>.bak (the previous file, mode 0600) and then <path> (mode 0644), each atomically (R-CLI-6 step 7).
func writeConfig(path, text string, previous []byte) error {
	return writeConfigOpts(path, text, previous, false)
}

// writeConfigOpts is writeConfig with the say of whether node.yml may change (R-CFG-58: `dmzctl edit node` only).
func writeConfigOpts(path, text string, previous []byte, nodeWritable bool) error {
	if previous != nil {
		if err := atomicWrite(path+".bak", previous, 0o600); err != nil {
			return Errorf("cannot write %s: %s", path+".bak", strerrorOf(err))
		}
	}
	// R-CFG-58: with the split layout the document is cut into dmzd.yml and node.yml; a plain edit never writes node.yml.
	if err := config.WriteFile(path, []byte(text), 0o644, config.WriteOpts{NodeWritable: nodeWritable}); err != nil {
		return Errorf("cannot write %s: %s", path, strerrorOf(err))
	}
	return nil
}

func strerrorOf(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return strerror(pe.Err)
	}
	return err.Error()
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".dmz-edit-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr, os.Chmod(name, mode)); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// UnifiedDiff is a unified diff with the given number of context lines, like Python's difflib.unified_diff with fromfile and tofile and
// no dates. Hunks are built from a longest-common-subsequence alignment.
func UnifiedDiff(a, b, fromfile, tofile string, context int) string {
	if a == b {
		return "" // difflib writes nothing, not even the header
	}
	al, bl := splitKeep(a), splitKeep(b)
	type op struct {
		tag    byte // ' ', '-', '+'
		line   string
		ai, bi int
	}
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case al[i] == bl[j]:
				lcs[i][j] = lcs[i+1][j+1] + 1
			case lcs[i+1][j] >= lcs[i][j+1]:
				lcs[i][j] = lcs[i+1][j]
			default:
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			ops = append(ops, op{' ', al[i], i, j})
			i++
			j++
		case j < m && (i >= n || lcs[i][j+1] > lcs[i+1][j]):
			ops = append(ops, op{'+', bl[j], i, j})
			j++
		default:
			ops = append(ops, op{'-', al[i], i, j})
			i++
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", fromfile, tofile)
	// group changed ops with context
	for k := 0; k < len(ops); {
		if ops[k].tag == ' ' {
			k++
			continue
		}
		start := k
		for start > 0 && k-start < context && ops[start-1].tag == ' ' {
			start--
		}
		// extend the hunk while the gap of equal lines is at most 2*context
		end := k
		for {
			for end < len(ops) && ops[end].tag != ' ' {
				end++
			}
			gap := 0
			e2 := end
			for e2 < len(ops) && ops[e2].tag == ' ' {
				gap++
				e2++
			}
			if e2 < len(ops) && gap <= 2*context {
				end = e2
				continue
			}
			if gap > context {
				gap = context
			}
			end += gap
			break
		}
		h := ops[start:end]
		aStart, bStart, aLen, bLen := h[0].ai, h[0].bi, 0, 0
		for _, o := range h {
			if o.tag != '+' {
				aLen++
			}
			if o.tag != '-' {
				bLen++
			}
		}
		fmt.Fprintf(&out, "@@ -%s +%s @@\n", rng(aStart, aLen), rng(bStart, bLen))
		for _, o := range h {
			out.WriteByte(o.tag)
			out.WriteString(o.line)
			if !strings.HasSuffix(o.line, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
		k = end
	}
	return out.String()
}

func rng(start, length int) string {
	// difflib: a one-line range is written as the line number alone; an empty one counts from the line before
	switch length {
	case 1:
		return fmt.Sprintf("%d", start+1)
	case 0:
		return fmt.Sprintf("%d,0", start)
	}
	return fmt.Sprintf("%d,%d", start+1, length)
}

func splitKeep(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for len(s) > 0 {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

// UnderChange returns a copy of the command tree s, named name, whose commands that run set Ctx.AskKeep first, so that an edit applied through the
// daemon asks "Keep this change?" (R-CLI-93, `dmzctl change forward add ...`). Only the subcommands listed in keep (by path below s, e.g.
// "add", "host add") stay; the readers and everything else are left out, because under `change` only writes live.
func UnderChange(s *Spec, name string, keep ...string) *Spec {
	want := map[string]bool{}
	for _, k := range keep {
		want[k] = true
	}
	var clone func(s *Spec, path string) *Spec
	clone = func(s *Spec, path string) *Spec {
		cp := *s
		cp.Subs = nil
		if run := s.Run; run != nil {
			cp.Run = func(c *Ctx, a *Args) int { c.AskKeep = true; return run(c, a) }
		}
		for _, sub := range s.Subs {
			p := strings.TrimSpace(path + " " + sub.Name)
			if want[p] || hasPrefixPath(want, p) {
				cp.Subs = append(cp.Subs, clone(sub, p))
			}
		}
		return &cp
	}
	cp := clone(s, "")
	cp.Name = name
	return cp
}

func hasPrefixPath(want map[string]bool, p string) bool {
	for k := range want {
		if strings.HasPrefix(k, p+" ") {
			return true
		}
	}
	return false
}
