// SPDX-License-Identifier: GPL-2.0-only

// Package featurescmd is `dmzctl features [FILE] [--json]`: which features the config uses and which it does not (R-AI-7).
// It is advice: it reads the validated model, changes nothing and prints no secret.
package featurescmd

import (
	"encoding/json"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/features"
)

func init() { cli.Register(Spec()) }

// Spec is the `features` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "features", Root: cli.RootConfig, Help: "features the config uses and does not use yet",
		Desc: "dmzctl features [FILE] [--json]: lists what the validated config uses (configured), what it does not (not_configured) and what\n" +
			"it switched off on purpose (declined), with a suggestion for each unused high or medium weight feature. Advice only: nothing\n" +
			"is changed. FILE defaults to the configured configuration.\n",
		Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the config to read (default: the configured one)"}},
		Flags: []*cli.Flag{
			{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print the report as JSON"},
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
	r := features.Analyse(m)
	if a.Bool("json") {
		b, _ := json.MarshalIndent(r, "", "  ")
		c.Printf("%s\n", b)
		return 0
	}
	for _, it := range r.Features {
		c.Printf("%-14s %-6s %s\n", it.State, it.Weight, it.Title)
	}
	if len(r.Suggestions) > 0 {
		c.Printf("\nSuggestions:\n")
		for _, it := range r.Features {
			if it.Suggestion != "" {
				c.Printf("- %s: %s\n", it.ID, it.Suggestion)
			}
		}
	}
	return 0
}
