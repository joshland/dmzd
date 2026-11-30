// SPDX-License-Identifier: GPL-2.0-only

// Command dmzctl operates and inspects the gateway (spec 13).
package main

import (
	"context"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"
	"os/signal"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/remotecmd" // dmzctl --host (Q-REMOTE-1)
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmzctl")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzctl %s\n", version.Version)
		return
	}
	// a closed stdout pipe (`dmzctl ... | head`) is not an error (R-CLI-3); Ctrl-C exits 130
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGPIPE, os.Interrupt)
	ctx, cancel := context.WithCancel(context.Background())
	interrupted := make(chan struct{})
	go func() {
		for s := range sig {
			if s == os.Interrupt {
				close(interrupted)
				cancel()
				return
			}
		}
	}()
	c := cli.NewCtx("dmzctl")
	c.Ctx = ctx
	c.Euid = os.Geteuid // the root rule (R-CLI-89)
	code := cli.Execute(c, cli.Root("dmzctl"), os.Args[1:])
	select {
	case <-interrupted:
		code = 130
	default:
	}
	os.Exit(code)
}
