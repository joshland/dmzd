// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/scrub"
)

func scrubSpec() *cli.Spec {
	return &cli.Spec{Name: "scrub", Root: cli.RootNone, Help: "remove secrets, certificates and identifying details from an OPNsense or pfSense config.xml",
		Desc: "Writes a copy of an OPNsense or pfSense backup that can be shared (a bug report, a migration question) and that `dmzctl migrate opnsense` still reads (R-MIG-22).\n" +
			"Secrets and key material (passwords and hashes, pre-shared keys, private and public keys, API keys, SNMP communities, certificates, CSRs, CRLs, any PEM block or long base64 blob) become REDACTED.\n" +
			"Host names, domains and user names become name-N, e-mail addresses mail-N@example.invalid, descriptions and notes descr-N (an interface's description stays: it names the zone).\n" +
			"IP and MAC addresses are mapped with a random key: networks stay networks and the last IPv4 octet stays, so gateways and pools still fit; a MAC keeps its vendor prefix unless --strict.\n" +
			"Default output: FILE with .scrubbed.xml in place of .xml; --out - writes to standard output. An existing file is never replaced.\n" +
			"Nothing is written if a value the scrub replaced is still in the output. Read the result before you share it: free text in a field the scrub does not know can still name you.",
		Args: []*cli.Arg{{Name: "file", N: cli.One, Help: "the config.xml backup (not encrypted)"}},
		Flags: []*cli.Flag{
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "where the scrubbed export goes (- for standard output)"},
			{Names: []string{"--keep-map"}, Dest: "keepmap", Kind: cli.String, Metavar: "FILE", Help: "also write which name, e-mail address and description each pseudonym stands for (mode 0600; keep it, do not share it)"},
			{Names: []string{"--strict"}, Dest: "strict", Kind: cli.Bool, Help: "MAC addresses lose their vendor prefix too"},
			{Names: []string{"--keep-descriptions"}, Dest: "keepdescr", Kind: cli.Bool, Help: "keep descriptions and notes (names and addresses in them are still replaced)"},
		},
		Run: runScrub}
}

func runScrub(c *cli.Ctx, a *cli.Args) int {
	in := a.Str("file")
	data, err := os.ReadFile(in)
	if err != nil {
		return c.Failf("cannot read %s: %v", in, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return c.Failf("%v", err)
	}
	res, err := scrub.Scrub(data, scrub.Options{Key: key, Strict: a.Bool("strict"), KeepDescriptions: a.Bool("keepdescr")})
	if err != nil {
		return c.Failf("%s: %v", in, err)
	}
	out := a.Str("out")
	if out == "" {
		out = strings.TrimSuffix(in, ".xml") + ".scrubbed.xml"
	}
	say := c.Stdout
	if out == "-" {
		say = c.Stderr
		if _, err := c.Stdout.Write(res.XML); err != nil {
			return c.Failf("%v", err)
		}
	} else if err := writeNew(out, res.XML, 0o644); err != nil {
		return c.Failf("%v", err)
	}
	if mp := a.Str("keepmap"); mp != "" {
		var b strings.Builder
		keys := make([]string, 0, len(res.Map))
		for k := range res.Map {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s\t%s\n", k, strings.ReplaceAll(res.Map[k], "\n", " "))
		}
		if err := writeNew(mp, []byte(b.String()), 0o600); err != nil {
			return c.Failf("%v", err)
		}
		fmt.Fprintf(say, "wrote the map to %s (mode 0600): keep it, do not share it\n", mp)
	}
	where := out
	if out == "-" {
		where = "standard output"
	}
	fmt.Fprintf(say, "wrote %s: %d secrets and %d certificates redacted, %d names, %d e-mail addresses, %d descriptions and %d other details replaced; addresses mapped\n",
		where, res.Secrets, res.Certificates, res.Names, res.Emails, res.Descriptions, res.Details)
	fmt.Fprintln(say, "read it before you share it: free text in a field the scrub does not know can still name you")
	return 0
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists: not replaced (remove it or give another --out)", path)
	}
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, strings.NewReader(string(data))); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
