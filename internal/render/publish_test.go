// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

const publishYAML = `  publish:
    - wan_ip: 203.0.113.2
      ports: [443, 32400]
      hosts:
        - {name: "*.example.org", to: 10.10.0.11, to_port: 32400}
        - {name: App.example.org, to: 10.10.0.10, acme_port: 81}
        - {name: shop.example.org, to: 10.10.0.10, proxy_protocol: true}
`

func publishPlan(t *testing.T) *plan.Plan {
	return rqPlanEdit(t, "gateway-standalone", func(s string) string {
		s = strings.Replace(s, "schema_version: 1\n", "", 1)
		if !strings.Contains(s, "schema_version: 2") {
			s = "schema_version: 2\n" + s
		}
		i := strings.Index(s, "\nfirewall:\n")
		if i < 0 {
			t.Fatal("the example has no firewall section")
		}
		i += len("\nfirewall:\n")
		end := len(s) // the example forwards tcp 443 itself: the section is replaced
		for j, ln := 0, strings.SplitAfter(s[i:], "\n"); j < len(ln); j++ {
			if ln[j] == "" {
				break
			}
			if c := ln[j][0]; c != ' ' && c != '#' && c != '\n' {
				end = i + len(strings.Join(ln[:j], ""))
				break
			}
		}
		return s[:i] + "  lan_to_wan: allow\n" + publishYAML + s[end:]
	})
}

// TestPublish_RFW47_Config: the names route, an exact name before a wildcard, unknown names close, port 80 serves Let's Encrypt checks only.
func TestPublish_RFW47_Config(t *testing.T) {
	c := rqFile(t, publishPlan(t), PublishConf)
	order := []string{
		"frontend tls_0_443", "bind fd@3", "tcp-request content reject\n",
		"use_backend tls_0_1 if { req.ssl_sni -m str -i app.example.org }", "use_backend tls_0_2 if", "use_backend tls_0_0 if { req.ssl_sni -m end -i .example.org }",
		"frontend tls_0_32400", "bind fd@4", "frontend http_0", "bind fd@5", "return status 404 if !known", "redirect scheme https code 301 if !acme",
		"use_backend acme_0_1 if", "use_backend none if { hdr(host),field(1,:) -m str -i shop.example.org }",
		"server s 10.10.0.11:32400\n", "server s 10.10.0.10:443\n", "backend acme_0_1", "server s 10.10.0.10:81\n", "server s 10.10.0.10:443 send-proxy-v2\n",
	}
	at := 0
	for _, w := range order {
		i := strings.Index(c[at:], w)
		if i < 0 {
			t.Fatalf("missing, or out of order: %q in\n%s", w, c)
		}
		at += i + len(w)
	}
	for _, bad := range []string{"default_backend", "stats ", "lua", "chroot", "\n    user ", " ssl ", "crt"} {
		if strings.Contains(c, bad) {
			t.Errorf("the configuration holds %q", bad)
		}
	}
	// the sockets systemd opens are in the order of the descriptors
	s := rqFile(t, publishPlan(t), publishSocket)
	if !strings.Contains(s, "ListenStream=203.0.113.2:443\nListenStream=203.0.113.2:32400\nListenStream=203.0.113.2:80\nFreeBind=yes\n") {
		t.Errorf("sockets:\n%s", s)
	}
}

// TestPublish_RFW47_InputPerAddress: the ports open on the WAN interface for the published address only, before the chain's closing drop.
func TestPublish_RFW47_InputPerAddress(t *testing.T) {
	nft := rqFile(t, publishPlan(t), "/etc/dmz/nftables.nft")
	want := `iifname "wan0" ip daddr 203.0.113.2 tcp dport { 443, 32400, 80 } accept`
	i := strings.Index(nft, want)
	if i < 0 || i > strings.Index(nft, "chain forward") {
		t.Fatalf("missing in the input chain: %s", want)
	}
}

// TestPublish_RFW48_OutputConfinesTheUser: replies, the servers, then a drop for everything else the proxy's user sends.
func TestPublish_RFW48_OutputConfinesTheUser(t *testing.T) {
	nft := rqFile(t, publishPlan(t), "/etc/dmz/nftables.nft")
	out := nft[strings.Index(nft, "chain output"):]
	out = out[:strings.Index(out, "}\n    chain")]
	at := 0
	for _, w := range []string{"meta skuid 61100 ct state established,related accept",
		"meta skuid 61100 ip daddr . tcp dport { 10.10.0.11 . 32400, 10.10.0.10 . 443, 10.10.0.10 . 81 } accept", "meta skuid 61100 counter drop"} {
		i := strings.Index(out[at:], w)
		if i < 0 {
			t.Fatalf("missing, or out of order: %q in\n%s", w, out)
		}
		at += i
	}
}

// TestPublish_RFW48_UnitConfined: no privilege and nothing of dmzd's in reach.
func TestPublish_RFW48_UnitConfined(t *testing.T) {
	if a := rqFile(t, publishPlan(t), publishSysuser); !strings.Contains(a, "\nu dmz-publish 61100 ") {
		t.Errorf("the account has not the number the ruleset confines: %s", a)
	}
	u := rqFile(t, publishPlan(t), publishService)
	for _, w := range []string{"User=61100", "CapabilityBoundingSet=\n", "AmbientCapabilities=\n", "NoNewPrivileges=yes", "ProtectSystem=strict", "InaccessiblePaths=-/etc/dmz -/run/dmz -/var/lib/dmz",
		"SystemCallFilter=~@privileged @resources", "MemoryMax=", "TasksMax=", "StartLimitIntervalSec=0", "RestrictAddressFamilies=AF_INET AF_UNIX\n"} {
		if !strings.Contains(u, w) {
			t.Errorf("missing %q", w)
		}
	}
}

// TestPublish_RFW47_AbsentRendersNothing: without the key there is no proxy, package, unit or rule.
func TestPublish_RFW47_AbsentRendersNothing(t *testing.T) {
	p := rqPlanEdit(t, "gateway-standalone", func(s string) string { return s })
	if p.File(PublishConf) != nil || p.File(publishSocket) != nil || strings.Contains(rqFile(t, p, "/etc/dmz/nftables.nft"), "skuid") || strings.Contains(strings.Join(p.Packages, " "), "haproxy") {
		t.Error("something of the proxy is rendered without firewall.publish")
	}
}
