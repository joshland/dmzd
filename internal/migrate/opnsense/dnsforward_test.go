// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"
)

// TestConvert_RMIG25_DomainOverridesAndAliases: Unbound's host aliases join the host overrides with the address of the override they name; a
// domain override becomes a forward zone (entries of one domain merged, forward-first as on_failure: recurse); the forwarding of every query becomes
// dns.upstream; DNS over TLS, another port, a forward to the box itself and a disabled entry are not written, each said why; blocklists and access
// lists are listed only because the export uses them. Both products, and the file validates.
func TestConvert_RMIG25_DomainOverridesAndAliases(t *testing.T) {
	for _, tc := range []struct {
		file         string
		yaml, not    []string
		report, nrep []string
	}{
		{
			file: "testdata/dns-forward.xml",
			yaml: []string{
				"  upstream:\n    mode: forward\n    servers:\n    - 192.0.2.10\n",
				"  - name: nas.lab.example\n      address: 10.20.0.50\n    - name: backup.lab.example\n      address: 10.20.0.50\n    - name: files.corp.example\n      address: 10.20.0.50\n",
				"    zones:\n    - zone: corp.example\n      forward:\n      - 10.20.0.53\n      - 10.20.0.54\n      on_failure: recurse\n",
				"    - zone: 10.in-addr.arpa\n      forward:\n      - 10.20.0.53\n",
			},
			not: []string{"k8s.example", "tls.example", "10.20.0.61", "self.example", "off.example", "gone.lab.example", "unused", "192.0.2.53", "old.lab.example"},
			report: []string{
				"the domain override `k8s.example` to 10.20.0.60 uses port 5353: dmzd forwards to port 53 only; not migrated",
				"the domain override `self.example` to 10.20.0.2: that is an address of the box itself",
				"the domain override `tls.example` to 192.0.2.53 uses DNS over TLS",
				"the domain override `k8s.example`: left out as a whole, since one of its servers could not be written",
				`host alias "gone.lab.example" names a host override that is not in the export or is disabled`,
				"every query forwarded over TCP in the export",
				"`corp.example`: forward first in the export is `on_failure: recurse`",
				"Unbound blocklists (DNSBL): not migrated",
				"1 Unbound access list(s): not migrated",
				"domain override `corp.example` to 10.20.0.53, 10.20.0.54 as a forward zone",
			},
			nrep: []string{"Use System Nameservers", "Unbound forwarding, DNS over TLS"},
		},
		{
			file: "testdata/dns-forward-pf.xml",
			yaml: []string{
				"  - name: nas.lab.example\n      address: 10.20.0.50\n    - name: backup.lab.example\n      address: 10.20.0.50\n",
				"    zones:\n    - zone: corp.example\n      forward:\n      - 10.20.0.53\n",
			},
			not: []string{"tls.example", "alt.example", "upstream"},
			report: []string{
				"the domain override `tls.example` to 10.20.0.55 uses DNS over TLS",
				"the domain override `alt.example` to 10.20.0.56 uses port 5353",
			},
			nrep: []string{"blocklists", "access list"},
		},
	} {
		t.Run(tc.file, func(t *testing.T) {
			res := convertFile(t, tc.file, Options{MACs: testMACs, Source: tc.file})
			if len(res.Report.Errors) > 0 {
				t.Fatalf("gateway.yml should validate, got %v\n%s", res.Report.Errors, res.YAML)
			}
			md := res.Report.Markdown()
			for _, w := range tc.yaml {
				if !strings.Contains(res.YAML, w) {
					t.Errorf("gateway.yml lacks %q\n%s", w, res.YAML)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(res.YAML, w) {
					t.Errorf("gateway.yml has %q\n%s", w, res.YAML)
				}
			}
			for _, w := range tc.report {
				if !strings.Contains(md, w) {
					t.Errorf("report lacks %q\n%s", w, md)
				}
			}
			for _, w := range tc.nrep {
				if strings.Contains(md, w) {
					t.Errorf("report has %q\n%s", w, md)
				}
			}
		})
	}
}
