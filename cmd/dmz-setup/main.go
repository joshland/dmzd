// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-setup interactively builds and validates gateway.yml (spec 13.15).
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/setup"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmz-setup")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmz-setup %s\n", version.Version)
		return
	}
	spec := setup.Command("dmz-setup", setup.NewEnv)
	if len(os.Args) == 3 && os.Args[1] == "--completion" && os.Args[2] == "bash" { // R-CLI-69: a leaf command, so no `completion` subcommand
		fmt.Print(cli.BashCompletion(spec, "dmz-setup"))
		return
	}
	os.Exit(cli.Execute(cli.NewCtx("dmz-setup"), spec, os.Args[1:]))
}
