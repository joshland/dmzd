// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("publish", renderPublish) }

// firewall.publish (R-FW-47 to R-FW-49, Q-FW-20): HAProxy sends TLS connections on a WAN address to LAN servers by the name in the ClientHello, unopened.
const (
	PublishConf    = "/etc/haproxy/dmzd.cfg"
	publishSocket  = "/etc/systemd/system/dmz-publish.socket"
	publishService = "/etc/systemd/system/dmz-publish.service"
	PublishSocket  = "dmz-publish.socket"
	PublishService = "dmz-publish.service"
	// publishUID is the proxy's user, by number: the ruleset names it (R-FW-48), and a ruleset that named a user would not load on a box where that
	// user is missing. 60578 to 61183 is the range systemd's UID list leaves unused.
	publishUID     = 61100
	publishSysuser = "/etc/sysusers.d/dmz-publish.conf"
	publishMaxConn = 4000
	acmePath       = "/.well-known/acme-challenge/"
)

// publishListener is one socket systemd opens; its place in the list is its file descriptor (3 is the first).
type publishListener struct {
	addr netip.AddrPort
	e    *model.Publish
	http bool
}

func publishListeners(m *model.Model) (out []publishListener) {
	for i := range m.Firewall.Publish {
		e := &m.Firewall.Publish[i]
		for _, p := range e.AllPorts() {
			out = append(out, publishListener{netip.AddrPortFrom(e.WanIP, uint16(p)), e, p == 80})
		}
	}
	return out
}

// publishMatch is the ACL test of a host name: the name itself, or for `*.x` every name that ends in `.x`, at any depth.
func publishMatch(fetch, name string) string {
	if suffix, ok := strings.CutPrefix(name, "*"); ok {
		return fmt.Sprintf("%s -m end -i %s", fetch, suffix)
	}
	return fmt.Sprintf("%s -m str -i %s", fetch, name)
}

// publishOrder is the hosts with exact names before wildcards: a name of its own wins over a wildcard that covers it, whatever the order in the file.
func publishOrder(e *model.Publish) (out []int) {
	for _, wild := range []bool{false, true} {
		for i, h := range e.Hosts {
			if strings.HasPrefix(h.Name, "*") == wild {
				out = append(out, i)
			}
		}
	}
	return out
}

func publishConfig(m *model.Model) string {
	var b strings.Builder
	f := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	f("# dmzd: firewall.publish (R-FW-47, Q-FW-20). TLS is passed through by name, never opened. Do not edit: dmzd rewrites this file.")
	f("global\n    log stdout format raw daemon\n    maxconn %d", publishMaxConn)
	f("defaults\n    log global\n    option dontlognull\n    timeout connect 5s\n    timeout client 1m\n    timeout server 1m\n    timeout client-fin 30s\n    timeout tunnel 1h")
	idx := map[*model.Publish]int{}
	for i := range m.Firewall.Publish {
		idx[&m.Firewall.Publish[i]] = i
	}
	for n, l := range publishListeners(m) {
		i := idx[l.e]
		if l.http {
			f("\n# %s: Let's Encrypt checks go to the host's server, everything else to https", l.addr)
			f("frontend http_%d\n    mode http\n    option httplog\n    timeout client 30s\n    timeout http-request 10s\n    bind fd@%d", i, n+3)
			f("    acl acme path_beg %s", acmePath)
			for _, j := range publishOrder(l.e) {
				f("    acl known %s", publishMatch("hdr(host),field(1,:)", l.e.Hosts[j].Name))
			}
			f("    http-request return status 404 if !known\n    http-request redirect scheme https code 301 if !acme")
			for _, j := range publishOrder(l.e) {
				h := l.e.Hosts[j]
				backend := fmt.Sprintf("acme_%d_%d", i, j)
				if h.AcmePort == 0 { // a name without acme_port never falls through to a wildcard's server
					backend = "none"
				}
				f("    use_backend %s if { %s }", backend, publishMatch("hdr(host),field(1,:)", h.Name))
			}
			continue
		}
		f("\n# %s", l.addr)
		f("frontend tls_%d_%d\n    mode tcp\n    option tcplog\n    bind fd@%d", i, l.addr.Port(), n+3)
		f("    tcp-request inspect-delay 5s\n    tcp-request content accept if { req.ssl_hello_type 1 }\n    tcp-request content reject")
		for _, j := range publishOrder(l.e) {
			f("    use_backend tls_%d_%d if { %s }", i, j, publishMatch("req.ssl_sni", l.e.Hosts[j].Name))
		}
	}
	none := false
	for i, e := range m.Firewall.Publish {
		for j, h := range e.Hosts {
			opt := ""
			if h.ProxyProtocol {
				opt = " send-proxy-v2"
			}
			f("\nbackend tls_%d_%d\n    mode tcp\n    server s %s:%d%s", i, j, h.To, h.ToPort, opt)
			if h.AcmePort != 0 {
				f("\nbackend acme_%d_%d\n    mode http\n    server s %s:%d", i, j, h.To, h.AcmePort)
			} else {
				none = none || e.Acme()
			}
		}
	}
	if none {
		f("\nbackend none\n    mode http\n    http-request return status 404")
	}
	return b.String()
}

func publishSocketUnit(m *model.Model) string {
	var b strings.Builder
	b.WriteString("# dmzd: the published ports (R-FW-48). systemd opens them, so the proxy needs no privilege; FreeBind listens on a VIP this node does not hold yet.\n" +
		"[Unit]\nDescription=dmzd published ports\n\n[Socket]\n")
	for _, l := range publishListeners(m) {
		fmt.Fprintf(&b, "ListenStream=%s\n", l.addr)
	}
	b.WriteString("FreeBind=yes\nBacklog=1024\nService=" + PublishService + "\n\n[Install]\nWantedBy=sockets.target\n")
	return b.String()
}

func publishServiceUnit(m *model.Model) string {
	return fmt.Sprintf(`# dmzd: the publishing proxy, confined (R-FW-48): no capability, no secret in reach, and the ruleset lets its user open connections to the published servers only.
[Unit]
Description=dmzd publishing proxy (HAProxy, TLS by name)
Requires=%[1]s
After=%[1]s network.target nftables.service
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=%[2]s -Ws -f %[3]s
ExecReload=/bin/kill -USR2 $MAINPID
KillMode=mixed
SuccessExitStatus=143
Restart=always
RestartSec=2
TimeoutStopSec=10
User=%[4]d
Group=%[4]d
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
InaccessiblePaths=-/etc/dmz -/run/dmz -/var/lib/dmz -/run/dbus
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
UMask=0077
LimitNOFILE=%[5]d
LimitCORE=0
MemoryMax=512M
TasksMax=128
CPUWeight=50

[Install]
WantedBy=multi-user.target
`, PublishSocket, sbin(m, "haproxy"), PublishConf, publishUID, 4*publishMaxConn)
}

// publishInputRules open the published ports, each on its own address (R-FW-47).
func publishInputRules(m *model.Model, wan string) (rules []string) {
	for _, e := range m.Firewall.Publish {
		var ps []string
		for _, p := range e.AllPorts() {
			ps = append(ps, fmt.Sprint(p))
		}
		rules = append(rules, fmt.Sprintf(`iifname "%s" ip daddr %s tcp dport { %s } accept`, m.AddrIface(e.WanIP, wan), e.WanIP, strings.Join(ps, ", ")))
	}
	return rules
}

// publishOutputRules confine the proxy's user (R-FW-48): replies, new connections to the published servers, nothing else, loopback included.
func publishOutputRules(m *model.Model) []string {
	var targets []string
	seen := map[string]bool{}
	add := func(a netip.Addr, port int64) {
		t := fmt.Sprintf("%s . %d", a, port)
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	for _, e := range m.Firewall.Publish {
		for _, h := range e.Hosts {
			add(h.To, h.ToPort)
			if h.AcmePort != 0 {
				add(h.To, h.AcmePort)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	u := fmt.Sprintf("meta skuid %d ", publishUID)
	return []string{
		u + "ct state established,related accept",
		u + "ip daddr . tcp dport { " + strings.Join(targets, ", ") + " } accept",
		u + "counter drop",
	}
}

func renderPublish(m *model.Model, p *plan.Plan) {
	p.OwnQuiet(PublishConf, publishSocket, publishService, publishSysuser)
	if len(m.Firewall.Publish) == 0 {
		return
	}
	p.AddPackage("haproxy")
	// `haproxy -c` refuses `fd@N` when that descriptor is not a socket, so the check reads the file with a plain address in its place
	p.AddFile(PublishConf, publishConfig(m), plan.Component("firewall"), plan.Notify("reload publish"),
		plan.Validate("sed 's/bind fd@[0-9]*/bind 127.0.0.1:1/' %s | "+sbin(m, "haproxy")+" -c -f /dev/stdin"))
	// systemd starts no unit as a number without an account. The unit keeps the number: were it taken, the proxy would run as that account, still confined by the ruleset
	p.AddFile(publishSysuser, fmt.Sprintf("# dmzd: the publishing proxy's account (R-FW-48)\nu dmz-publish %d \"dmzd publishing proxy\" /\n", publishUID),
		plan.Component("firewall"), plan.Notify("restart publish"))
	p.AddFile(publishSocket, publishSocketUnit(m), plan.Component("firewall"), plan.Notify("daemon-reload", "restart publish"))
	p.AddFile(publishService, publishServiceUnit(m), plan.Component("firewall"), plan.Notify("daemon-reload", "restart publish"))
	p.AddService(PublishSocket, "firewall", true, "started")
	p.AddService(PublishService, "firewall", true, "started")
}
