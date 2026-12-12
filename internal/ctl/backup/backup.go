// SPDX-License-Identifier: GPL-2.0-only

// Package backup is `dmzctl backup create|list|show|prune` and `dmzctl restore POINT|--last-good` (R-CLI-55, R-CLI-56, Q-CLI-15): the restore points of
// internal/restorepoint, and the recovery from one. Secret files are never in a point; a restore says which must be supplied again.
package backup

import (
	"bufio"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

func init() {
	cli.Register(cli.AliasOf(BackupSpec(), "dmzctl config backup")) // R-CLI-105
	cli.Register(cli.AliasOf(RestoreSpec(), "dmzctl config restore"))
}

// BackupSpec is the `backup` group.
func BackupSpec() *cli.Spec {
	return &cli.Spec{
		Name: "backup", Root: cli.RootYes, Help: "restore points: create, list, show, prune (R-CLI-55)",
		Desc: "dmzctl backup create [--reason TEXT] | list | show POINT | prune: the restore points under /var/lib/dmz/restore (mode 0700).\n\n" +
			"dmzd takes one by itself before an install, an apply, a takeover and an upgrade, and at every confirm (the newest confirm point is the last good).\n" +
			"A point holds gateway.yml, the dmz state and the network files the takeover replaces. Secret files are never copied: the manifest lists their names.\n" +
			fmt.Sprintf("Retention: the newest %d points are kept and points older than %d days are dropped; the newest confirm point is never dropped.\n", restorepoint.KeepCount, int(restorepoint.MaxAge.Hours()/24)) +
			"Restore a point with `dmzctl restore POINT` or `dmzctl restore --last-good`.\n",
		Subs: []*cli.Spec{
			{Name: "create", Help: "take a restore point now",
				Flags: []*cli.Flag{{Names: []string{"--reason"}, Dest: "reason", Kind: cli.String, Default: "manual", Metavar: "TEXT", Help: "the reason recorded in the point and its name (the package uses upgrade)"}},
				Run:   runCreate},
			{Name: "list", Help: "list the restore points: name, time, reason", Run: runList},
			{Name: "show", Help: "print the manifest of a point", Args: []*cli.Arg{{Name: "point", N: cli.One, Help: "the name from `backup list`"}}, Run: runShow},
			{Name: "prune", Help: "apply the retention now", Run: runPrune},
		},
	}
}

// RestoreSpec is the `restore` command.
func RestoreSpec() *cli.Spec {
	return &cli.Spec{
		Name: "restore", Root: cli.RootYes, Help: "restore a point: validate, show what changes, apply under the rollback window (R-CLI-56)",
		Desc: "dmzctl restore POINT | --last-good [--yes]: put the gateway.yml of a restore point back and apply it.\n\n" +
			"It validates the point, shows what changes (the diff of gateway.yml and the secrets that are missing now), asks y/N unless --yes, takes a point named\n" +
			"pre-restore of the current state, applies the point through the normal apply (the rollback window of R-APPLY-52 applies; confirm with `dmzctl confirm`)\n" +
			"and says which secrets must be supplied again (`dmzctl secret check`). Secrets are never in a point.\n" +
			"A restore is refused on a Terraform-managed box: Terraform state is the recovery there (R-CLI-57).\n",
		Flags: []*cli.Flag{
			{Names: []string{"--last-good"}, Dest: "last-good", Kind: cli.Bool, Help: "restore the newest point taken at a confirm"},
			{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"},
		},
		Args: []*cli.Arg{{Name: "point", N: cli.Optional, Help: "the name from `dmzctl backup list`"}},
		Run:  runRestore,
	}
}

func runCreate(c *cli.Ctx, a *cli.Args) int {
	p, err := restorepoint.Take(c.Root(), a.Str("reason"), c.Now(), restorepoint.Options{})
	if err != nil {
		return c.Failf("cannot take the restore point: %v", err)
	}
	c.Printf("restore point %s (%d files; %d secrets are not copied)\n", p.Name, len(p.Files), len(p.SecretsNeeded))
	return 0
}

func runList(c *cli.Ctx, a *cli.Args) int {
	ps, err := restorepoint.List(c.Root())
	if err != nil {
		return c.Fail(err)
	}
	if len(ps) == 0 {
		c.Println("no restore points yet")
		return 0
	}
	tw := tabwriter.NewWriter(c.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTIME\tREASON")
	for i := len(ps) - 1; i >= 0; i-- { // newest first
		fmt.Fprintf(tw, "%s\t%s\t%s\n", ps[i].Name, ps[i].Time.Format("2006-01-02 15:04:05 MST"), ps[i].Reason)
	}
	_ = tw.Flush()
	return 0
}

func runShow(c *cli.Ctx, a *cli.Args) int {
	p, err := restorepoint.Get(c.Root(), a.Str("point"))
	if err != nil {
		return c.Fail(err)
	}
	b, _ := json.MarshalIndent(p.Manifest, "", "  ")
	c.Printf("%s\n", b)
	return 0
}

func runPrune(c *cli.Ctx, a *cli.Args) int {
	removed, err := restorepoint.Prune(c.Root(), c.Now())
	if err != nil {
		return c.Fail(err)
	}
	c.Printf("pruned %d restore point(s)\n", len(removed))
	for _, n := range removed {
		c.Printf("  %s\n", n)
	}
	return 0
}

// missingSecrets are the secrets of the point that have no value on this box.
func missingSecrets(c *cli.Ctx, p *restorepoint.Point) []string {
	var out []string
	for _, s := range p.SecretsNeeded {
		if !secretfiles.Inspect(c.RP(s)).IsSet() {
			out = append(out, s)
		}
	}
	return out
}

func runRestore(c *cli.Ctx, a *cli.Args) int {
	if a.Bool("last-good") && a.Str("point") != "" {
		return c.Failf("give a point or --last-good, not both")
	}
	return runRestoreWith(c, a, a.Bool("last-good"), a.Str("point"), false)
}

// runRestoreWith restores the last good point or the named one; keep asks "Keep this change?" after the apply (`undo`, R-CLI-92).
func runRestoreWith(c *cli.Ctx, a *cli.Args, lastGood bool, point string, keep bool) int {
	// R-CLI-57: Terraform state is the recovery of a managed box
	if err := managed.Refuse(c.Root(), "restore"); err != nil {
		return c.Failf("%v. Terraform state is the recovery there: apply the earlier state with Terraform", err)
	}
	var p *restorepoint.Point
	var err error
	switch {
	case lastGood:
		p, err = restorepoint.LastGood(c.Root())
	case point != "":
		p, err = restorepoint.Get(c.Root(), point)
	default:
		return c.Failf("name a restore point (dmzctl backup list) or give --last-good")
	}
	if err != nil {
		return c.Fail(err)
	}
	doc, err := p.GatewayYML(c.Root())
	if err != nil {
		return c.Fail(err)
	}
	parsed, err := config.Parse(doc)
	var pm *model.Model
	if err == nil {
		pm, err = model.Resolve(parsed)
	}
	if err != nil {
		return c.Failf("restore point %s holds a gateway.yml that is not valid, nothing was changed: %v", p.Name, err)
	}
	cur, _ := config.ReadFile(c.ConfigPath(nil))
	c.Printf("restore point %s (%s, %s)\n", p.Name, p.Time.Format("2006-01-02 15:04:05 MST"), p.Reason)
	if d := cli.UnifiedDiff(string(cur), string(doc), "current gateway.yml", "restore point gateway.yml", 3); d != "" {
		c.Printf("gateway.yml changes:\n%s", d)
	} else {
		c.Println("gateway.yml is the same as the current one")
	}
	// report-66: a point whose document names its NICs differently from the live one (before a pair conversion: no wan0p, no ha0) needs them renamed back
	rename := linksDiffer(cur, pm)
	if rename {
		c.Printf("the restore point names the NICs differently from the live configuration: the restore renames them (dmz_rename_links), and each link drops briefly; run it from the console\n")
	}
	missing := missingSecrets(c, p)
	if len(missing) > 0 {
		c.Printf("secrets that must be supplied again (they are not in a point):\n  %s\n", strings.Join(missing, "\n  "))
	}
	if !a.Bool("yes") {
		fmt.Fprint(c.Stderr, "Restore this point and apply it? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
			c.Println("not restored")
			return 1
		}
	}
	// R-APPLY-54: a restore and an apply exclude each other. The lock is held while the point of the current state is taken; the apply that follows
	// takes it itself (the daemon or the engine), so the restore never waits on its own lock.
	release, err := apply.OSFS{Root: c.Root()}.Lock(apply.LockPath, false)
	if err != nil {
		return c.Fail(err)
	}
	restorepoint.Safe(c.Root(), "pre-restore", c.Now(), c.Stderr, restorepoint.Options{})
	release()
	// R-CFG-60: a restore puts back the node part too (ApplyOpts.NodeWritable), once the pre-restore point holds the state before.
	opts := cli.ApplyOpts{Daemon: true, NoPoint: true, Keep: keep, NodeWritable: true}
	if rename {
		opts.Vars = []string{"dmz_rename_links=true"} // in-process, as `ha add` applies a rename
	}
	if rc := cli.ApplyDocument(c, doc, opts); rc != 0 {
		fmt.Fprintf(c.Stderr, "%s: the restore did not apply; the state before it is the point named pre-restore (dmzctl backup list)\n", c.Prog)
		return rc
	}
	if len(missing) > 0 {
		c.Printf("supply the secrets again, then check them: dmzctl secret check\n")
	} else {
		c.Println("no secret is missing; dmzctl secret check lists their state")
	}
	return 0
}

// linksDiffer reports whether the NICs the live document names (name, MAC, kernel-name match: the apply's link list, R-LINK-4) differ from the point's
// (report-66). A live document that cannot be read counts as no difference: the apply's own name check then speaks.
func linksDiffer(cur []byte, point *model.Model) bool {
	parsed, err := config.Parse(cur)
	if err != nil || point == nil {
		return false
	}
	live, err := model.Resolve(parsed)
	if err != nil {
		return false
	}
	key := func(m *model.Model) string {
		var b strings.Builder
		for _, l := range apply.ExtrasFromModel(m).Links {
			fmt.Fprintf(&b, "%s|%s|%s\n", l.Name, strings.ToLower(l.Mac), l.MatchName)
		}
		return b.String()
	}
	return key(live) != key(point)
}
