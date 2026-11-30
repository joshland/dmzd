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

// TestDDNS_QDNS13_SwitchAndNamesFile: with the switch on (the map form or the list form) the names file is rendered, without any secret, and notifies
// `update ddns` (R-DNS-30); with enabled: false nothing is installed, as without names, and the paths stay owned so an apply removes them.
func TestDDNS_QDNS13_SwitchAndNamesFile(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {name: wan0, match: {name: eth0}, address: dhcp}\n" +
		"lan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}\n"
	entry := "{provider: route53, name: home.example.com, zone: Z0EXAMPLE, secret_file: /etc/dmz/ddns/route53.secret}"
	for _, on := range []string{"ddns: [" + entry + "]\n", "ddns: {enabled: true, names: [" + entry + "]}\n", "ddns: {names: [" + entry + "]}\n"} {
		p := renderText(t, base+on)
		f, ok := fileText(p, DDNSNames)
		if !ok || !strings.Contains(f, `"name": "home.example.com"`) || !strings.Contains(f, `"zone": "Z0EXAMPLE"`) || strings.Contains(f, "AKIA") {
			t.Errorf("%s: names file:\n%s", on, f)
		}
		notified := false
		for _, x := range p.Files {
			if x.Path == DDNSNames {
				for _, n := range x.Notify {
					notified = notified || n == "update ddns"
				}
			}
		}
		if !notified {
			t.Errorf("%s: the names file does not notify update ddns", on)
		}
		if _, ok := fileText(p, ddnsTimer); !ok {
			t.Errorf("%s: no timer", on)
		}
	}
	off := renderText(t, base+"ddns: {enabled: false, names: ["+entry+"]}\n")
	for _, f := range []string{ddnsService, ddnsTimer, DDNSNames} {
		if _, ok := fileText(off, f); ok {
			t.Errorf("off: %s rendered", f)
		}
		if !strings.Contains(strings.Join(off.AllOwned(), " "), f) {
			t.Errorf("off: %s not owned", f)
		}
	}
	for _, s := range off.Services {
		if s.Name == ddnsTimerName {
			t.Error("off: the timer is a service of the plan")
		}
	}
}
