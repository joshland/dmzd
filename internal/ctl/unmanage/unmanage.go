// SPDX-License-Identifier: GPL-2.0-only

// Package unmanage is `dmzctl unmanage` (R-CLI-57): the one release of a Terraform-managed box. It is local and root only, and it is not in the API
// and not in webbs.
package unmanage

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

func init() { cli.Register(Spec()) }

var geteuid = os.Geteuid

// Spec is the `unmanage` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "unmanage", Root: cli.RootYes, Help: "release this box from Terraform (root, on the node; the box becomes local-managed)",
		Desc: "dmzctl unmanage: remove the Terraform-managed marker (/var/lib/dmz/managed). After it dmzctl apply and edit work again, and Terraform no longer owns the box.\n" +
			"Local only: root on the node (console or a local shell). It is logged and the doctor warns about it (R-CLI-57).\n",
		Flags: []*cli.Flag{{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"}},
		Run:   run,
	}
}

func run(c *cli.Ctx, a *cli.Args) int {
	// a scratch root (tests) is not the real system; the real one needs root
	if c.Root() == "" && geteuid() != 0 {
		return c.Failf("unmanage needs root on the node: run: sudo dmzctl unmanage")
	}
	m, err := managed.Read(c.Root())
	if err != nil {
		return c.Fail(err)
	}
	if m == nil {
		c.Println("this box is not Terraform-managed: nothing to do")
		return 0
	}
	if !a.Bool("yes") {
		fmt.Fprintf(c.Stderr, "This box is Terraform-managed (since %s). Releasing it lets dmzctl and webbs change it, and Terraform will see drift.\nRelease it? [y/N] ", m.Since.Format("2006-01-02 15:04 MST"))
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
			c.Println("not released")
			return 1
		}
	}
	if err := managed.Release(c.Root(), c.Now()); err != nil {
		return c.Fail(err)
	}
	msg := "released from Terraform management by dmzctl unmanage (managed since " + m.Since.Format("2006-01-02T15:04:05Z07:00") + ")"
	c.ExecRaw(0, apply.Cmd{Argv: []string{"logger", "-t", "dmzctl", "-p", "auth.notice", msg}}) // best effort: the journal line
	c.Printf("released: this box is local-managed now (%s)\n", managed.Marker)
	return 0
}
