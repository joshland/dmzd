// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestDDNS_RDNS25_UpdateJob: a document with `ddns` renders the confined update service (no capability: it only reads and asks) and its 5-minute
// timer, enabled and started on every node; without `ddns` neither is rendered, and the paths are owned so that removing `ddns` removes them.
func TestDDNS_RDNS25_UpdateJob(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\n" +
		"lan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\n"
	p := renderText(t, base+"ddns: [{provider: route53, name: home.example.com, secret_file: /etc/dmz/ddns/route53.secret}]\n")
	svc, ok := fileText(p, ddnsService)
	if !ok || !strings.Contains(svc, "\nExecStart=/usr/bin/dmzctl ddns update --if-changed\n") || !strings.Contains(svc, "\nCapabilityBoundingSet=\n") ||
		!strings.Contains(svc, "\nNoNewPrivileges=yes\n") || !strings.Contains(svc, "\nProtectSystem=strict\n") {
		t.Errorf("service:\n%s", svc)
	}
	if tm, ok := fileText(p, ddnsTimer); !ok || !strings.Contains(tm, "\nOnUnitActiveSec=5min\n") {
		t.Errorf("timer:\n%s", tm)
	}
	found := false
	for _, s := range p.Services {
		if s.Name == ddnsTimerName {
			found = s.Enabled && s.State != nil && *s.State == "started"
		}
	}
	if !found {
		t.Errorf("the timer is not enabled and started: %+v", p.Services)
	}
	q := renderText(t, base)
	if _, ok := fileText(q, ddnsService); ok {
		t.Error("rendered without ddns")
	}
	owned := strings.Join(q.AllOwned(), " ")
	if !strings.Contains(owned, ddnsService) || !strings.Contains(owned, ddnsTimer) {
		t.Errorf("not owned: %s", owned)
	}
}
