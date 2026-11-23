// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-mcp is a stdio MCP server for dmzd (docs/admin/MCP.md). It runs as the user, never as root, and never prints a token.
package main

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/mcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmz-mcp")
	if clicomplete.Handle("dmz-mcp", &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"--version"}}}, Subs: []*clicomplete.Node{{Name: "completion", ArgVals: []string{"bash"}}}}, os.Args[1:], os.Stdout) { // R-CLI-69
		return
	}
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
