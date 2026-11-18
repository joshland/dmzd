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
	os.Exit(cli.Execute(cli.NewCtx("dmz-setup"), setup.Command("dmz-setup", setup.NewEnv), os.Args[1:]))
}
