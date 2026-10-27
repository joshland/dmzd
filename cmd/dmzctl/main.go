// SPDX-License-Identifier: GPL-2.0-only

// Command dmzctl: not implemented yet.
package main

import (
	"fmt"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzctl %s\n", version.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "dmzctl: not implemented yet")
	os.Exit(2)
}
