// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-ha-guard is the HA guard of a pair that shares one WAN port (R-CLI-36, 11-shared-wan.md): hold file, sync channel, startup decision,
// takeback. It takes no arguments and reads the configuration from DMZ_CONFIG / DMZ_ROOT. dmz-ha-guard.service runs it.
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/haguardd"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmz-ha-guard")
	if clicomplete.Handle("dmz-ha-guard", &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"-h", "--help", "--version"}}}, Subs: []*clicomplete.Node{{Name: "completion", ArgVals: []string{"bash"}}}}, os.Args[1:], os.Stdout) { // R-CLI-69
		return
	}
	if len(os.Args) > 1 {
		if os.Args[1] == "--version" {
			fmt.Printf("dmz-ha-guard %s\n", version.Version)
			return
		}
		fmt.Fprintln(os.Stderr, "usage: dmz-ha-guard (no arguments; the configuration comes from DMZ_CONFIG / DMZ_ROOT)")
		if os.Args[1] == "-h" || os.Args[1] == "--help" {
			return
		}
		os.Exit(2)
	}
	os.Exit(haguardd.Main())
}
