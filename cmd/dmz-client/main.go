// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-client enrols this machine into a dmz firewall's WireGuard VPN (R-CLI-35).
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/clientcmd"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmz-client")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmz-client %s\n", version.Version)
		return
	}
	os.Exit(clientcmd.Main(cli.NewCtx("dmz-client"), clientcmd.OSDeps(), os.Args[1:]))
}
