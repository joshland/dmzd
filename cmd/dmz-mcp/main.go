// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-mcp is a stdio MCP server for dmzd (docs/MCP.md). It runs as the user, never as root, and never prints a token.
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/mcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmz-mcp")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmz-mcp %s\n", version.Version)
		return
	}
	cfg, err := mcp.LoadDefaultConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "dmz-mcp:", err)
		os.Exit(1)
	}
	srv := mcp.New(cfg, os.Stderr)
	srv.Root = os.Getenv("DMZ_ROOT")
	if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dmz-mcp:", err)
		os.Exit(1)
	}
}
