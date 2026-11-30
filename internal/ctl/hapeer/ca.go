// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"errors"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

func init() { ha.AddSub(CASpec()) }

// CASpec is `ha ca` (R-API-22): the pair CA's public certificate for Prometheus and dmz-mcp, and its state on this node.
func CASpec() *cli.Spec {
	return &cli.Spec{
		Name: "ca", Help: "the pair CA that signs both nodes' API certificates (Q-SEC-6)",
		Subs: []*cli.Spec{
			{
				Name: "show", Help: "print the pair CA certificate (public, PEM): the ca_file for Prometheus and dmz-mcp",
				Desc: "dmzctl ha ca show > dmz-pair-ca.pem: the CA certificate only, never its key. Every node of the pair prints the same one. " +
					"docs/admin/OBSERVABILITY.md, Scraping a pair",
				Run: runCAShow,
			},
			{
				Name: "status", Help: "the pair CA and this node's API certificate: issuer, expiry, the names it carries (read only)",
				Run: runCAStatus,
			},
		},
	}
}

func runCAShow(c *cli.Ctx, _ *cli.Args) int {
	b, err := os.ReadFile(c.RP(pairca.CACertFile))
	if errors.Is(err, os.ErrNotExist) {
		return c.Failf("this node has no pair CA (%s): dmzctl ha peer setup on the primary makes it and carries it to the secondary", pairca.CACertFile)
	}
	if err != nil {
		return c.Failf("%v (run it as root: the HA key directory is 0750)", err)
	}
	if pairca.LoadCert(c.Root()) == nil {
		return c.Failf("%s holds no CA certificate", pairca.CACertFile)
	}
	c.Printf("%s\n", strings.TrimSpace(string(b)))
	return 0
}

func runCAStatus(c *cli.Ctx, _ *cli.Args) int {
	ca := pairca.LoadCert(c.Root())
	if ca == nil {
		c.Printf("pair CA     none (%s): this node's API certificate is self-signed and pinned (R-API-3); dmzctl ha peer setup on the primary makes the CA\n", pairca.CACertFile)
	} else {
		c.Printf("pair CA     %s, sha256 %s, valid until %s\n", ca.Subject.CommonName, pairca.FingerprintOf(ca), ca.NotAfter.UTC().Format(time.DateOnly))
	}
	in, err := pairca.Describe(c.RP(CertFile), ca)
	if err != nil {
		c.Printf("API cert    %s: %v\n", CertFile, err)
		return 1
	}
	by := "self-signed"
	if in.ByCA {
		by = "issued by the pair CA"
	} else if ca != nil {
		by = "NOT issued by the pair CA (dmzd issues it within the hour; systemctl restart dmzd does it now)"
	}
	left := in.NotAfter.Sub(c.Now())
	c.Printf("API cert    %s, %s, valid until %s (%d days), sha256 %s\n", CertFile, by, in.NotAfter.UTC().Format(time.DateOnly), int(left.Hours()/24), in.SHA256)
	var names []string
	for _, a := range in.Names.IPs {
		names = append(names, a.String())
	}
	names = append(names, in.Names.DNS...)
	c.Printf("names       %s\n", strings.Join(names, " "))
	return 0
}
