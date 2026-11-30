// SPDX-License-Identifier: GPL-2.0-only

package installer

import (
	"io"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// ProbeSshdDropin renders the sshd drop-in of the probe login (R-SEC-44): key only, one forced command, no tty, no forwarding.
func ProbeSshdDropin() string {
	return "# dmzd probe login (R-SEC-44, Q-WEB-8): an ssh key and one forced command that prints the box's facts as JSON. Removed by `dmzctl probe disable`.\n" +
		"Match User " + ProbeUser + "\n" +
		"    AuthorizedKeysFile " + ProbeKeys + "\n" +
		"    ForceCommand " + ProbeCmd + "\n" +
		"    PermitTTY no\n" +
		"    AllowTcpForwarding no\n" +
		"    X11Forwarding no\n"
}

// ProbeAuthorizedLine makes the authorized_keys line from a public key: the options pin the one command and drop everything else.
func ProbeAuthorizedLine(key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return "", cli.Errorf("the key must be exactly one public key line")
	}
	typ, _, ok := strings.Cut(key, " ")
	if !ok || !(strings.HasPrefix(typ, "ssh-") || strings.HasPrefix(typ, "ecdsa-") || strings.HasPrefix(typ, "sk-")) {
		return "", cli.Errorf("not a public key line (it must start with the key type, for example ssh-ed25519; options are not accepted)")
	}
	return `restrict,command="` + ProbeCmd + `" ` + key + "\n", nil
}

// ProbeSpec is the `probe` group.
func ProbeSpec() *cli.Spec {
	return &cli.Spec{
		Name: "probe", Root: cli.RootYes, Help: "the read-only ssh probe login of a bare box (root; R-SEC-44)",
		Desc: "dmzctl probe: the temporary ssh login `probe` (key only, forced command `dmzctl host probe`) that returns the box's hardware and NIC facts as JSON (R-WEB-58).\n\n" +
			"  dmzctl probe enable --key FILE|--key-stdin [--for 24h]\n  dmzctl probe disable\n  dmzctl probe status\n\n" +
			"The doctor warns while the login exists (R-DOC-7).\n",
		Subs: []*cli.Spec{
			{Name: "enable", Help: "create the login with one public key",
				Flags: []*cli.Flag{
					{Names: []string{"--key"}, Dest: "key", Kind: cli.String, Metavar: "FILE", Help: "the public key file"},
					{Names: []string{"--key-stdin"}, Dest: "key-stdin", Kind: cli.Bool, Help: "read the public key from stdin"},
					{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "how long it stays (default 24h, at most 7d)"}},
				Run: runProbeEnable},
			{Name: "disable", Help: "remove the login, its key file, ssh drop-in and timer", Run: runProbeDisable},
			{Name: "status", Help: "is the login enabled", Run: func(c *cli.Ctx, _ *cli.Args) int { statusLine(c, ProbeUser, probeState); return 0 }},
		},
	}
}

func runProbeEnable(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "probe enable") {
		return 1
	}
	d, err := ParseFor(a.Str("for"))
	if err != nil {
		return c.Fail(err)
	}
	var raw []byte
	switch {
	case a.Bool("key-stdin") && a.Str("key") != "":
		return c.Failf("give --key FILE or --key-stdin, not both")
	case a.Bool("key-stdin"):
		raw, err = io.ReadAll(io.LimitReader(c.Stdin, 16<<10))
	case a.Str("key") != "":
		raw, err = os.ReadFile(a.Str("key"))
	default:
		return c.Failf("give the public key: --key FILE or --key-stdin")
	}
	if err != nil {
		return c.Fail(err)
	}
	line, err := ProbeAuthorizedLine(string(raw))
	if err != nil {
		return c.Fail(err)
	}
	if !AccountExists(c.Root(), ProbeUser) {
		if err := userAdd(c, "-m", "-s", probeShell, ProbeUser); err != nil { // no password is set: the account stays locked, only the key opens it
			return c.Fail(err)
		}
	}
	if err := writeFile(c, ProbeKeys, line, 0o644); err != nil {
		return c.Fail(err)
	}
	if err := writeFile(c, ProbeSshd, ProbeSshdDropin(), 0o644); err != nil {
		return c.Fail(err)
	}
	until := c.Now().Add(d)
	if err := setExpiry(c, ProbeUser, probeState, until); err != nil {
		return c.Fail(err)
	}
	reloadSshd(c)
	if err := armTimer(c, ProbeTimer, "probe", d); err != nil {
		return c.Fail(cli.Errorf("the expiry timer did not start: %v (the login is enabled: run dmzctl probe disable when done)", err))
	}
	c.Printf("probe login enabled until %s: ssh %s@<this box> (key only)\n", until.UTC().Format("2006-01-02 15:04 MST"), ProbeUser)
	return 0
}

func runProbeDisable(c *cli.Ctx, _ *cli.Args) int {
	if !needRoot(c, "probe disable") {
		return 1
	}
	dropTimer(c, ProbeTimer)
	if AccountExists(c.Root(), ProbeUser) {
		c.ExecRaw(cmdTimeout, cmd("pkill", "-KILL", "-u", ProbeUser))
		if r := c.ExecRaw(cmdTimeout, cmd("userdel", "-f", "-r", ProbeUser)); r.Err != nil && AccountExists(c.Root(), ProbeUser) {
			return c.Fail(cli.Errorf("userdel: %s", strings.TrimSpace(r.Stderr)))
		}
	}
	for _, p := range []string{ProbeKeys, ProbeSshd, probeState} {
		removeFile(c, p)
	}
	reloadSshd(c)
	c.Println("probe login removed")
	return 0
}
