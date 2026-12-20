// SPDX-License-Identifier: GPL-2.0-only

// Package configcmd is `dmzctl config`: backup, restore, import, export and migrate in one group (R-CLI-105, Q-WEB-12), and the portable document of
// export and import (R-CLI-104).
package configcmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/backup"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/migrate"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	"git.ashbyte.com/Firewallers/dmzd/internal/nicbind"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

func init() { cli.Register(Spec()) }

// Spec is the `config` group (R-CLI-105): today's backup, restore and migrate, unchanged, and import and export.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "config", Root: cli.RootConfig, Help: "print the configuration; backup, restore, import, export, migrate",
		Desc: "dmzctl config [backup | restore | import | export | migrate]\n\n" +
			"Bare, it prints this box's configuration (node.yml and dmzd.yml joined); with --host, the remote dmzd's.\n" +
			"backup, restore and migrate are the commands of the same names (dmzctl backup, restore and migrate stay as aliases).\n" +
			"export writes this box's configuration as one portable file: no NIC binding, no secret value. import reads such a file, or a webbs workstation document,\n" +
			"binds every interface to a NIC of this box, asks for the secrets, validates and writes node.yml and dmzd.yml; it applies nothing.",
		Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE", Help: "the configuration to print"}},
		Run:   runPrint,
		Subs: []*cli.Spec{
			backup.BackupSpec(), backup.RestoreSpec(),
			{Name: "export", Root: cli.RootConfig, Help: "write this box's configuration as one portable file (R-CLI-104)",
				Desc: "dmzctl config export [FILE]: the unified document (node.yml and dmzd.yml joined), with every NIC binding (match) removed and no secret value:\n" +
					"the secret files are named by path only. Without FILE it goes to stdout.",
				Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE", Help: "the configuration to export"},
					{Names: []string{"--anonymize"}, Dest: "anonymize", Kind: cli.Bool, Help: "map addresses and MACs, replace names and comments: for a field report or an example (R-CLI-118)"},
					{Names: []string{"--strict"}, Dest: "strict", Kind: cli.Bool, Help: "with --anonymize, hide the MAC vendor prefix too"},
					{Names: []string{"--keep-map"}, Dest: "keepmap", Kind: cli.String, Metavar: "FILE", Help: "with --anonymize, write which names and texts were replaced to FILE (mode 0600)"}},
				Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "where to write it"}},
				Run:  runExport},
			{Name: "import", Root: cli.RootYes, Help: "bind a portable file to this box's NICs and write it (R-CLI-104)",
				Desc: "dmzctl config import FILE [--zone NAME=IFACE]... [--no-secrets]: every interface without a NIC (the WAN, each LAN zone, the HA interface, an\n" +
					"ethernet link, a bond member) is bound to a NIC of this box, by --zone or by a prompt that lists the NICs; one left unbound refuses the import.\n" +
					"Then each secret the file names and this box lacks is asked for without echo (--no-secrets leaves them; apply warns until they are set).\n" +
					"The result is validated, a restore point is taken, and node.yml and dmzd.yml are written. Nothing is applied: run dmzctl apply.",
				Flags: []*cli.Flag{
					{Names: []string{"--zone"}, Dest: "zone", Kind: cli.Append, Metavar: "NAME=IFACE", Help: "bind the interface NAME to this box's NIC IFACE (repeatable)"},
					{Names: []string{"--no-secrets"}, Dest: "no-secrets", Kind: cli.Bool, Help: "do not ask for the secrets"},
				},
				Args: []*cli.Arg{{Name: "file", N: cli.One, Help: "an export or a webbs workstation document"}},
				Run:  runImport},
			migrate.Spec(),
		},
	}
}

func asMap(v any) *config.Map { m, _ := v.(*config.Map); return m }

func get(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

func str(v any) string { s, _ := v.(string); return s }

// Portable removes every NIC binding from a document (R-CLI-104): the `match` of each slot. Secret files stay named by path; their values were never in it.
func Portable(doc *config.Map) *config.Map {
	out := config.Clone(doc).(*config.Map)
	for _, s := range nicbind.Slots(out) {
		s.M.Delete("match")
	}
	return out
}

// runPrint prints the configuration as dmzd reads it (R-CFG-59: node.yml and dmzd.yml joined).
func runPrint(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	b, err := config.ReadFile(path)
	if err != nil {
		return c.Failf("cannot read %s: %s", path, cli.ErrText(err))
	}
	c.Stdout.Write(b) //nolint:errcheck
	return 0
}

func runExport(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	b, err := config.ReadFile(path) // R-CFG-59: node.yml and dmzd.yml joined
	if err != nil {
		return c.Failf("cannot read %s: %s", path, cli.ErrText(err))
	}
	doc, err := config.Parse(b)
	if err != nil {
		return c.Failf("%s: %v", path, err)
	}
	m, ok := doc.(*config.Map)
	if !ok {
		return c.Failf("%s: the configuration is not a mapping", path)
	}
	if (a.Bool("strict") || a.Str("keepmap") != "") && !a.Bool("anonymize") {
		return c.Failf("--strict and --keep-map go with --anonymize")
	}
	p := Portable(m)
	head := "# dmzd configuration export (dmzctl config export): no NIC binding, no secret value. Import it with dmzctl config import.\n"
	var replaced map[string]string
	if a.Bool("anonymize") { // R-CLI-118
		var leaks []string
		replaced, leaks, err = anonymizeDoc(p, a.Bool("strict"))
		if err != nil {
			return c.Fail(err)
		}
		if len(leaks) > 0 {
			return c.Failf("not written: the anonymizer left raw identifiers (%s); this is a defect, report it without the file", strings.Join(leaks, ", "))
		}
		head = "# dmzd configuration export, anonymized (dmzctl config export --anonymize): addresses and MACs mapped, names and comments replaced.\n"
		// a portable document lacks its NIC bindings, so it is compared with itself before the change: anonymizing must add no error
		if before, after := validate.Validate(Portable(m)), validate.Validate(p); len(after) > len(before) {
			fmt.Fprintf(c.Stderr, "note: anonymizing made the document invalid (%d new error(s)); the first: %s\n", len(after)-len(before), after[len(after)-1])
		}
	}
	text, err := cli.Dump(p)
	if err != nil {
		return c.Fail(err)
	}
	text = head + text
	if km := a.Str("keepmap"); km != "" {
		keys := make([]string, 0, len(replaced))
		for k := range replaced {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "%s\t%s\n", k, replaced[k])
		}
		if err := os.WriteFile(km, []byte(b.String()), 0o600); err != nil {
			return c.Failf("cannot write %s: %s", km, cli.ErrText(err))
		}
	}
	out := a.Str("file")
	if out == "" {
		fmt.Fprint(c.Stdout, text)
		return 0
	}
	if err := os.WriteFile(out, []byte(text), 0o640); err != nil {
		return c.Failf("cannot write %s: %s", out, cli.ErrText(err))
	}
	fmt.Fprintf(c.Stderr, "exported to %s (%d interface(s) to bind on import)\n", out, len(nicbind.Slots(m)))
	return 0
}

// bindings reads --zone NAME=IFACE.
func bindings(vals []string) (map[string]string, error) {
	out := map[string]string{}
	for _, v := range vals {
		n, i, ok := strings.Cut(v, "=")
		if !ok || n == "" || i == "" {
			return nil, cli.Errorf("--zone %q: use NAME=IFACE (dmzctl config import shows the names)", v)
		}
		out[n] = i
	}
	return out, nil
}

func runImport(c *cli.Ctx, a *cli.Args) int {
	src := a.Str("file")
	b, err := os.ReadFile(src)
	if err != nil {
		return c.Failf("cannot read %s: %s", src, cli.ErrText(err))
	}
	parsed, err := config.Parse(b)
	if err != nil {
		return c.Failf("%s: %v", src, err)
	}
	doc, ok := parsed.(*config.Map)
	if !ok {
		return c.Failf("%s: not a configuration (a mapping of sections)", src)
	}
	nics, _ := webbs.ListNICs(c.RP("/sys/class/net"))
	byName := map[string]webbs.NIC{}
	for _, n := range nics {
		byName[n.Name] = n
	}
	given, err := bindings(a.List("zone"))
	if err != nil {
		return c.Fail(err)
	}
	// Q-WEB-13 1A: a device name typed on the workstation (`match: {name: ens18}`) is bound to that NIC's MAC first, without a prompt
	var bnics []nicbind.NIC
	for _, n := range nics {
		bnics = append(bnics, nicbind.NIC{Name: n.Name, MAC: n.MAC})
	}
	for _, s := range nicbind.Slots(doc) { // --zone wins over the document's device name
		if given[s.Name] != "" && nicbind.Placeholder(s) != "" {
			s.M.Delete("match")
		}
	}
	bound, err := nicbind.Resolve(doc, bnics)
	if err != nil {
		return c.Fail(err)
	}
	for _, b := range bound {
		fmt.Fprintf(c.Stdout, "bound %s\n", b)
	}
	var in *bufio.Reader
	used := map[string]string{}
	for _, s := range nicbind.Slots(doc) { // a NIC bound above is not offered twice
		if m := asMap(get(s.M, "match")); m != nil {
			if mac := str(get(m, "mac")); mac != "" {
				used[strings.ToLower(mac)] = s.Name
			}
		}
	}
	for _, s := range nicbind.Slots(doc) {
		if get(s.M, "match") != nil {
			continue // already bound (a document that kept its binding)
		}
		iface := given[s.Name]
		delete(given, s.Name)
		if iface == "" {
			if in == nil {
				in = bufio.NewReader(c.Stdin)
			}
			if iface, err = askNIC(c, in, s.Name, nics); err != nil {
				return c.Fail(err)
			}
		}
		n, ok := byName[iface]
		if !ok {
			return c.Failf("%s: there is no NIC %q on this box (%s)", s.Name, iface, nicNames(nics))
		}
		if other := used[n.MAC]; other != "" {
			return c.Failf("%s: the NIC %s is already bound to %s", s.Name, iface, other)
		}
		used[n.MAC] = s.Name
		mm := config.NewMap()
		mm.Set("mac", n.MAC)
		s.M.Set("match", mm)
	}
	if len(given) > 0 {
		var names []string
		for k := range given {
			names = append(names, k)
		}
		sort.Strings(names)
		return c.Failf("--zone names no interface of the file: %s", strings.Join(names, ", "))
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		fmt.Fprintln(c.Stderr, "import refused, the configuration would be invalid:")
		for _, e := range errs {
			fmt.Fprintf(c.Stderr, "  - %s\n", e)
		}
		return 1
	}
	if !a.Bool("no-secrets") {
		if code := askSecrets(c, doc); code != 0 {
			return code
		}
	}
	text, err := cli.Dump(doc)
	if err != nil {
		return c.Fail(err)
	}
	node, shared, err := config.Split([]byte(text))
	if err != nil {
		return c.Fail(err)
	}
	restorepoint.Safe(c.Root(), "import", c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55
	dir := filepath.Dir(c.RP("/etc/dmz/" + config.MainFile))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return c.Fail(err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{config.NodeFile, node}, {config.MainFile, shared}} {
		if err := config.AtomicWrite(filepath.Join(dir, f.name), f.data, 0o640); err != nil {
			return c.Failf("cannot write %s: %s", f.name, cli.ErrText(err))
		}
	}
	fmt.Fprintf(c.Stdout, "imported %s: %s and %s written; nothing applied (run dmzctl apply)\n", src, filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile))
	return 0
}

func nicNames(nics []webbs.NIC) string {
	var n []string
	for _, x := range nics {
		n = append(n, x.Name)
	}
	if len(n) == 0 {
		return "none found"
	}
	return "NICs: " + strings.Join(n, ", ")
}

// askNIC prompts for the NIC of one interface, listing this box's NICs (R-CLI-104, Q-WEB-12 point 6 A).
func askNIC(c *cli.Ctx, in *bufio.Reader, name string, nics []webbs.NIC) (string, error) {
	if f, ok := c.Stdin.(*os.File); !ok || !secret.IsTerminal(f) {
		return "", cli.Errorf("%s has no NIC: give --zone %s=IFACE (%s)", name, name, nicNames(nics))
	}
	fmt.Fprintf(c.Stdout, "NIC for %s:\n", name)
	for i, n := range nics {
		link := "no link"
		if n.Carrier {
			link = "link"
		}
		fmt.Fprintf(c.Stdout, "  %d) %s  %s  %s\n", i+1, n.Name, n.MAC, link)
	}
	fmt.Fprint(c.Stdout, "number or name: ")
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", cli.Errorf("%s: no answer", name)
	}
	line = strings.TrimSpace(line)
	if i, err := strconv.Atoi(line); err == nil && i >= 1 && i <= len(nics) {
		return nics[i-1].Name, nil
	}
	return line, nil
}

// askSecrets asks, without echo, for each secret the document names that this box lacks; an empty answer leaves it (apply warns, R-APPLY-63).
func askSecrets(c *cli.Ctx, doc *config.Map) int {
	var todo []secretfiles.Ref
	for _, r := range secretfiles.Needed(doc) {
		if !secretfiles.Inspect(c.RP(r.Path)).OK() {
			todo = append(todo, r)
		}
	}
	if len(todo) == 0 {
		return 0
	}
	f, ok := c.Stdin.(*os.File)
	if !ok || !secret.IsTerminal(f) {
		fmt.Fprintf(c.Stderr, "%d secret(s) are not set; without a terminal they are left (dmzctl secret check lists them, apply warns):\n", len(todo))
		for _, r := range todo {
			fmt.Fprintf(c.Stderr, "  dmzctl secret set %s   (%s)\n", r.Path, r.Purpose)
		}
		return 0
	}
	for _, r := range todo {
		fmt.Fprintf(c.Stdout, "%s (%s), %s; empty to leave it for later: ", r.Path, r.Key, r.Purpose)
		v, err := secret.ReadHidden(f)
		fmt.Fprintln(c.Stdout)
		if err != nil {
			return c.Failf("reading the secret: %v", err)
		}
		if v == "" {
			continue
		}
		if err := secretfiles.Write(r.Key, r.Path, c.RP(r.Path), []byte(v), false); err != nil && !errors.Is(err, secretfiles.ErrExists) {
			return c.Fail(err)
		}
	}
	return 0
}
