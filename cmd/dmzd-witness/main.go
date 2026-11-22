// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-witness: not implemented yet.
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmzd-witness")
	if clicomplete.Handle("dmzd-witness", &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"--version"}}}, Subs: []*clicomplete.Node{{Name: "completion", ArgVals: []string{"bash"}}}}, os.Args[1:], os.Stdout) { // R-CLI-69
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzd-witness %s\n", version.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "dmzd-witness: not implemented yet")
	os.Exit(2)
}
