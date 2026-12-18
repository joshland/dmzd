// SPDX-License-Identifier: GPL-2.0-only

// Package webuser is `dmzctl web user add | passwd | remove | list` (R-SEC-52): the users of the web interface, who are not Linux accounts and
// not API tokens. A password is typed on a terminal, twice, without echo; it is never an argument and never printed.
package webuser

import (
	"encoding/json"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
)

func init() { cli.Register(Spec()) }

// Spec is the `web` command group.
func Spec() *cli.Spec {
	name := []*cli.Arg{{Name: "name", N: cli.One, Help: "the web user's name"}}
	return &cli.Spec{
		Name: "web", Root: cli.RootYes, Help: "the web interface's users (not Linux accounts, not API tokens)",
		Desc: "dmzctl web user add | passwd | remove | list: R-SEC-52. A web user logs in to the web interface only. Roles: apply (read, plan, apply, confirm,\n" +
			"roll back) and read. The password is typed twice without echo, at least 10 characters; changing it or removing the user logs them out.\n\n" +
			"  dmzctl web user add NAME [--role apply|read]\n  dmzctl web user passwd NAME\n  dmzctl web user remove NAME\n  dmzctl web user list [--json]\n",
		Subs: []*cli.Spec{{Name: "user", Help: "add, change, remove and list web users", Subs: []*cli.Spec{
			{Name: "add", Help: "make a web user (the password is asked on the terminal)", Args: name,
				Flags: []*cli.Flag{{Names: []string{"--role"}, Dest: "role", Kind: cli.String, Default: "apply", Choices: webauth.Roles, Help: "apply (the default), read, or admin (also secrets, the WAN and the VIPs)"}},
				Run:   runAdd},
			{Name: "passwd", Help: "set a web user's password (their sessions end)", Args: name, Run: runPasswd},
			{Name: "remove", Help: "remove a web user (their sessions end)", Args: name, Run: runRemove},
			{Name: "list", Help: "list the web users (never a password or hash)",
				Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print JSON"}}, Run: runList},
		}}},
	}
}

func store(c *cli.Ctx) *webauth.Store { return &webauth.Store{Path: c.RP(webauth.UsersPath)} }

// password asks for a new password twice and checks the rule before anything is hashed.
func password(c *cli.Ctx, command string) (string, int) {
	pw, code := secret.PromptValue(c, command)
	if code != 0 {
		return "", code
	}
	if err := webauth.CheckPasswordRule(pw); err != nil {
		return "", c.Fail(err)
	}
	return pw, 0
}

func runAdd(c *cli.Ctx, a *cli.Args) int {
	n := a.Str("name")
	if _, ok, err := store(c).Get(n); err != nil {
		return c.Fail(err)
	} else if ok {
		return c.Failf("web user %s exists (dmzctl web user passwd %s changes the password)", n, n)
	}
	pw, code := password(c, "dmzctl web user add "+n)
	if code != 0 {
		return code
	}
	if err := store(c).Add(n, a.Str("role"), pw, c.Now()); err != nil {
		return c.Fail(err)
	}
	c.Printf("web user %s added (role %s)\n", n, a.Str("role"))
	return 0
}

func runPasswd(c *cli.Ctx, a *cli.Args) int {
	n := a.Str("name")
	if _, ok, err := store(c).Get(n); err != nil {
		return c.Fail(err)
	} else if !ok {
		return c.Failf("no web user %s (dmzctl web user list)", n)
	}
	pw, code := password(c, "dmzctl web user passwd "+n)
	if code != 0 {
		return code
	}
	if err := store(c).SetPassword(n, pw, c.Now()); err != nil {
		return c.Fail(err)
	}
	c.Printf("password of web user %s changed; their sessions have ended\n", n)
	return 0
}

func runRemove(c *cli.Ctx, a *cli.Args) int {
	if err := store(c).Remove(a.Str("name")); err != nil {
		return c.Fail(err)
	}
	c.Printf("web user %s removed; their sessions have ended\n", a.Str("name"))
	return 0
}

func runList(c *cli.Ctx, a *cli.Args) int {
	l, err := store(c).List()
	if err != nil {
		return c.Fail(err)
	}
	if a.Bool("json") {
		if l == nil {
			l = []webauth.User{}
		}
		b, _ := json.MarshalIndent(l, "", "  ")
		c.Printf("%s\n", b)
		return 0
	}
	if len(l) == 0 {
		c.Printf("no web users (dmzctl web user add NAME)\n")
		return 0
	}
	for _, u := range l {
		c.Printf("%-20s %-6s added %s\n", u.Name, u.Role, strings.SplitN(u.Created.Format("2006-01-02T15:04"), "T", 2)[0])
	}
	return 0
}
