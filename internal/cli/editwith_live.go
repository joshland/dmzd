// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// ApplyFn applies an edited config instead of the full `dmzctl apply` (R-CLI-6 step 9: the `dns override` commands apply live, R-CLI-22).
// It gets the path of the config that was just written and the new config, and returns the exit status.
type ApplyFn func(c *Ctx, path string, next *config.Map) int

// EditWith is Edit (R-CLI-6) with its own last step: unless --dry-run or --no-apply stops the pipeline earlier, apply runs where Edit would
// run the full apply.
func EditWith(c *Ctx, a *Args, mut Mutation, apply ApplyFn) int {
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
		// R-APPLY-49, Q-APPLY-10 option A: with the daemon running the change goes through it (validate, plan, apply, confirm), like Edit; the live apply
		// of the caller is for a box without the daemon.
		d, derr := viaDaemon(c, path, ApplyOpts{})
		if derr != nil {
			return c.Fail(derr)
		}
		if d != nil {
			if summary != "" {
				c.Println(summary)
			}
			return ApplyThroughDaemon(c, d, newText, true, ApplyOpts{ConfirmNow: c.Env("DMZ_CONFIRM_NOW") != ""})
		}
	}
	if err := writeConfig(path, newText, oldFileBytes(path)); err != nil {
		return c.Fail(err)
	}
	if summary != "" {
		c.Println(summary)
	}
	if opts.NoApply {
		c.Println("not applied (--no-apply); run `dmzctl apply` when ready")
		return 0
	}
	return apply(c, path, next)
}
