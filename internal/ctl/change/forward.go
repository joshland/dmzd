// SPDX-License-Identifier: GPL-2.0-only

package change

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/fw"
)

// forwardSpec is `change forward add|rm` (R-CLI-93, R-CLI-95): the flag form of `fw forward` unchanged, and the positional form
// `add tcp/443 HOST[:PORT]` and `rm tcp/443`. The flags of the old form are not required here, since the positional form has none; the old form
// still demands them, by the check in run.
func forwardSpec() *cli.Spec {
	old := find(fw.Spec(), "forward")
	mk := func(name string, args []*cli.Arg, positional func(c *cli.Ctx, a *cli.Args) int) *cli.Spec {
		o := find(old, name)
		cp := *o
		cp.Flags = nil
		for _, f := range o.Flags {
			g := *f
			g.Required = false
			cp.Flags = append(cp.Flags, &g)
		}
		cp.Args = args
		legacy := o.Run
		cp.Run = func(c *cli.Ctx, a *cli.Args) int {
			c.AskKeep = true
			if a.Has("spec") {
				for _, d := range []string{"proto", "port", "to", "to-port"} {
					if a.Has(d) {
						return c.Failf("give tcp/443 HOST[:PORT], or the options --proto --port --to, not both")
					}
				}
				return positional(c, a)
			}
			for _, f := range o.Flags {
				if f.Required && !a.Has(f.Dest) {
					return c.Failf("say what to forward: dmzctl change forward %s tcp/443%s, or give %s", name, map[string]string{"add": " HOST[:PORT]", "rm": ""}[name], f.Names[0])
				}
			}
			return legacy(c, a)
		}
		return &cp
	}
	add := mk("add", []*cli.Arg{
		{Name: "spec", N: cli.Optional, Help: "PROTO/PORT: tcp/443, udp/5060, tcp+udp/53 or a range tcp/8000-8010"},
		{Name: "target", N: cli.Optional, Help: "the LAN host, HOST or HOST:PORT"},
	}, func(c *cli.Ctx, a *cli.Args) int {
		spec, err := fw.ParseForwardSpec(a.Str("spec"))
		if err != nil {
			return c.Fail(err)
		}
		if a.Str("target") == "" {
			return c.Failf("forward %s to which host? dmzctl change forward add %s HOST[:PORT]", spec.Text, spec.Text)
		}
		to, toPort, err := fw.ParseForwardTarget(a.Str("target"))
		if err != nil {
			return c.Fail(err)
		}
		wan, err := fw.ForwardWanIP(a.Str("wan-ip"))
		if err != nil {
			return c.Fail(err)
		}
		return cli.Edit(c, a, func(cfg *config.Map) (string, error) { return fw.ForwardAdd(cfg, spec, to, toPort, wan) })
	})
	rm := mk("rm", []*cli.Arg{
		{Name: "spec", N: cli.Optional, Help: "PROTO/PORT of the forward to remove, e.g. tcp/443"},
	}, func(c *cli.Ctx, a *cli.Args) int {
		spec, err := fw.ParseForwardSpec(a.Str("spec"))
		if err != nil {
			return c.Fail(err)
		}
		wan, err := fw.ForwardWanIP(a.Str("wan-ip"))
		if err != nil {
			return c.Fail(err)
		}
		return cli.Edit(c, a, func(cfg *config.Map) (string, error) { return fw.ForwardRm(cfg, spec, wan) })
	})
	return &cli.Spec{Name: "forward", Help: old.Help, Subs: []*cli.Spec{add, rm}}
}
