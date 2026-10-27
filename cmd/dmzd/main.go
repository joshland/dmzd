// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd: not implemented yet.
package main

import (
	"fmt"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzd %s\n", version.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "dmzd: not implemented yet")
	os.Exit(2)
}
