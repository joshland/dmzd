// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd renders and applies a firewall/router configuration.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: dmzd render --config FILE --out DIR | dmzd --version")
		return 2
	}
	switch args[0] {
	case "--version", "version":
		fmt.Fprintf(stdout, "dmzd %s\n", version.Version)
		return 0
	case "render":
		return cmdRender(args[1:], stderr)
	}
	fmt.Fprintf(stderr, "dmzd: unknown command %q\n", args[0])
	return 2
}

// cmdRender writes the rendered files of a config and plan.json into DIR in the golden layout (the install path with "/" written as "__").
func cmdRender(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the gateway.yml to render (default: the configured path)")
	out := fs.String("out", "", "the directory to write the golden layout to")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Fprintln(stderr, "dmzd render: --out DIR is required")
		return 2
	}
	if *cfgPath == "" {
		*cfgPath = config.Path(os.Getenv)
	}
	doc, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "dmzd: cannot read %s: %v\n", *cfgPath, err)
		return 1
	}
	m, err := model.Resolve(doc)
	if err != nil {
		if ce, ok := err.(*model.ConfigError); ok {
			fmt.Fprintf(stderr, "dmzd: %s is invalid:\n", *cfgPath)
			for _, e := range ce.Errors {
				fmt.Fprintf(stderr, "  - %s\n", e)
			}
			return 1
		}
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	for name, content := range render.Render(m).Snapshot() {
		if err := os.WriteFile(filepath.Join(*out, name), content, 0o644); err != nil {
			fmt.Fprintf(stderr, "dmzd: %v\n", err)
			return 1
		}
	}
	return 0
}
