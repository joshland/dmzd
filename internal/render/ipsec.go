// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// IPsec site-to-site (R-IPSEC-5 to R-IPSEC-12): swanctl.conf with one connection per tunnel (if_id_in and if_id_out set to the tunnel's if_id), the secrets in a
// separate 0600 file, charon's own settings, the strongSwan package and unit. The namespaces, the XFRM interfaces and the namespace ruleset are the VPN
// renderer's (vpn.go, vpnrun); the main ruleset's IKE rules are firewall.go's.

const (
	ipsecXfrmDev = "lo" // the XFRM interface's underlay device: lo (the strongSwan documentation's choice), so the interface does not depend on the WAN device (a shared-WAN standby has none)
	ipsecXfrmMTU = 1400 // ESP over IPv4 with NAT-T leaves room for 1400 bytes of payload on a 1500 link
	ipsecUnit    = "strongswan.service"
)

// ipsecSecretsFile is the conf.d file that holds the pre-shared keys: mode 0600, owner root (R-IPSEC-11).
const ipsecSecretsInclude = "conf.d/dmzd-secrets.conf"

func ipsecPaths(m *model.Model) (conf, secrets, drop, privDir string) {
	f := distro.Of(m.Distro)
	return f.SwanctlDir() + "/swanctl.conf", f.SwanctlDir() + "/" + ipsecSecretsInclude, f.StrongswanD() + "/zz-dmzd.conf", f.SwanctlDir() + "/private"
}

// ipsecPrivName is the file the private key of a tunnel is copied to, where `swanctl --load-creds` reads keys.
func ipsecPrivName(name string) string { return "dmzd-" + name + ".pem" }

// secretToken is the reference to a secret file that the apply replaces with the file's content when it installs the file (R-IPSEC-11).
func secretToken(path string) string { return "@@SECRET:" + path + "@@" }

// pskToken is the same for a pre-shared key: the apply writes the file's content as `0s<base64>` (R-SEC-59), so no byte of it is read as swanctl syntax.
func pskToken(path string) string { return "@@PSK:" + path + "@@" }

// swanctlConf is the connections of the document (R-IPSEC-5). It holds no secret.
func swanctlConf(m *model.Model) string {
	var b strings.Builder
	b.WriteString("# dmzd (IPsec, R-IPSEC-5): one route-based connection per tunnel; the secrets are in " + ipsecSecretsInclude + " (mode 0600).\n")
	b.WriteString("connections {\n")
	for _, t := range m.IPsecTunnels() {
		s := t.IPsec
		local, haveLocal := m.IPsecLocalAddr(t)
		fmt.Fprintf(&b, "    %s {\n", t.Name)
		for _, w := range ipsecWarnings(t) {
			fmt.Fprintf(&b, "        # WARNING: %s\n", w)
		}
		fmt.Fprintf(&b, "        # local: %s; the XFRM interface %s lives in the namespace %s\n", s.Local, t.Name, t.Namespace)
		if !s.Initiate {
			b.WriteString("        # initiate: false; the peer starts this tunnel, traffic from this side triggers a start (R-IPSEC-26)\n")
		}
		b.WriteString("        version = 2\n")
		if haveLocal {
			fmt.Fprintf(&b, "        local_addrs = %s\n", local)
		}
		fmt.Fprintf(&b, "        remote_addrs = %s\n", s.Peer)
		fmt.Fprintf(&b, "        proposals = %s\n", strings.Join(s.IKE, ","))
		b.WriteString("        dpd_delay = 30s\n")
		if s.Unique != "no" {
			fmt.Fprintf(&b, "        unique = %s\n", s.Unique) // R-IPSEC-27; "no" is charon's default
		}
		if s.Initiate {
			b.WriteString("        keyingtries = 0\n") // R-IPSEC-28 (report-124): never give up; each sequence backs off (retransmit_base), the next starts after it
		}
		b.WriteString("        local {\n")
		if s.PSKFile != "" {
			b.WriteString("            auth = psk\n")
		} else {
			b.WriteString("            auth = pubkey\n")
			fmt.Fprintf(&b, "            certs = %s\n", s.Cert)
		}
		if s.LocalID != "" {
			fmt.Fprintf(&b, "            id = %s\n", s.LocalID)
		}
		b.WriteString("        }\n        remote {\n")
		if s.PSKFile != "" {
			b.WriteString("            auth = psk\n")
		} else {
			b.WriteString("            auth = pubkey\n")
			fmt.Fprintf(&b, "            cacerts = %s\n", s.CA)
		}
		if id := ipsecRemoteID(s); id != "" {
			fmt.Fprintf(&b, "            id = %s\n", id)
		}
		b.WriteString("        }\n        children {\n")
		fmt.Fprintf(&b, "            %s {\n", t.Name)
		fmt.Fprintf(&b, "                local_ts = %s\n", prefixList(s.LocalNets))
		fmt.Fprintf(&b, "                remote_ts = %s\n", prefixList(s.PeerNets))
		fmt.Fprintf(&b, "                esp_proposals = %s\n", strings.Join(s.ESP, ","))
		fmt.Fprintf(&b, "                if_id_in = %d\n", s.IfID)
		fmt.Fprintf(&b, "                if_id_out = %d\n", s.IfID)
		// R-IPSEC-26 (Q-VPN-5 C): the initiating end starts the SA and restarts it; the answering end installs a trap policy, so its traffic still brings
		// the tunnel up, and leaves a closed or dead SA to the initiator (one IKE SA by construction when both ends are dmzd). R-IPSEC-28 (report-124): the
		// initiating end traps as well, so traffic starts the tunnel again after an initiation that failed for good (a peer without the connection loaded
		// answers NO_PROPOSAL_CHOSEN, which keyingtries does not retry).
		if s.Initiate {
			b.WriteString("                start_action = trap|start\n                dpd_action = restart\n                close_action = start\n")
		} else {
			b.WriteString("                start_action = trap\n                dpd_action = trap\n                close_action = trap\n")
		}
		b.WriteString("            }\n        }\n    }\n")
	}
	b.WriteString("}\n\ninclude " + ipsecSecretsInclude + "\n")
	return b.String()
}

func prefixList(l []netip.Prefix) string {
	s := make([]string, len(l))
	for i, p := range l {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// ipsecRemoteID is the identity charon expects of the peer: the configured one, else the peer's address (a DNS peer: none, charon uses the name).
func ipsecRemoteID(s *model.IPsecSpec) string {
	if s.RemoteID != "" {
		return s.RemoteID
	}
	if s.PeerAddr.IsValid() {
		return s.PeerAddr.String()
	}
	return ""
}

// ipsecWarnings are the findings a reader of swanctl.conf must see (R-IPSEC-12, R-IPSEC-10).
func ipsecWarnings(t *model.Tunnel) []string {
	var w []string
	s := t.IPsec
	for _, p := range append(append([]string{}, s.IKE...), s.ESP...) {
		if validate.IPsecWeakSuite(p) && s.WeakOverride == p {
			w = append(w, "the weak suite "+p+" is in use on purpose (weak_override)")
		}
	}
	if !s.PeerAddr.IsValid() {
		w = append(w, "the peer is a DNS name: the firewall cannot pin IKE and ESP to its address, so they are accepted from any source (R-IPSEC-10); charon still authenticates")
	}
	return w
}

// ipsecSecrets is the secrets file (R-IPSEC-11): only token references to the files named in the document, replaced with their content by the apply.
func ipsecSecrets(m *model.Model) string {
	var b strings.Builder
	b.WriteString("# dmzd (IPsec secrets, R-IPSEC-11): mode 0600, owner root. The text between the markers is the content of the file named in the document, put in at install.\n")
	b.WriteString("secrets {\n")
	for _, t := range m.IPsecTunnels() {
		s := t.IPsec
		if s.PSKFile == "" {
			continue
		}
		fmt.Fprintf(&b, "    ike-%s {\n", t.Name)
		if s.LocalID != "" {
			fmt.Fprintf(&b, "        id-local = %s\n", s.LocalID)
		}
		if id := ipsecRemoteID(s); id != "" {
			fmt.Fprintf(&b, "        id-remote = %s\n", id)
		}
		fmt.Fprintf(&b, "        secret = %s\n    }\n", pskToken(s.PSKFile))
	}
	b.WriteString("}\n")
	return b.String()
}

// ipsecCharonConf is charon's own settings: route-based tunnels take their routes from the namespaces (vpnrun), so charon installs none (R-IPSEC-6); the
// retransmission timeouts get a random jitter, so two ends that retry the same tunnel do not stay in step (R-IPSEC-28).
const ipsecCharonConf = `# dmzd (R-IPSEC-6): the routes of an IPsec tunnel are in its namespace, set by dmz-vpn; charon installs none in the main table.
# dmzd (R-IPSEC-28): up to 20% random jitter on each retransmission timeout, so retries of two ends do not stay in step.
charon {
    install_routes = no
    retransmit_jitter = 20
}
`

func renderIPsec(m *model.Model, p *plan.Plan) {
	conf, secrets, drop, privDir := ipsecPaths(m)
	p.OwnQuiet(conf, secrets, drop, privDir+"/dmzd-*.pem") // stale files go when the last tunnel does (R-APPLY-41)
	tunnels := m.IPsecTunnels()
	if len(tunnels) == 0 {
		return
	}
	p.AddPackage("strongswan") // R-IPSEC-2: only a configuration that uses IPsec installs it
	p.AddFile(drop, ipsecCharonConf, plan.Component("vpn"), plan.Notify("restart strongswan"))
	p.AddFile(conf, swanctlConf(m), plan.Component("vpn"), plan.Mode(0o644), plan.Notify("reload swanctl"))
	p.AddFile(secrets, ipsecSecrets(m), plan.Component("vpn"), plan.Mode(0o600), plan.Secret(), plan.Notify("reload swanctl"))
	for _, t := range tunnels {
		if t.IPsec.Key != "" { // swanctl reads private keys from its private directory only: the key file's content goes there at install
			p.AddFile(privDir+"/"+ipsecPrivName(t.Name), secretToken(t.IPsec.Key), plan.Component("vpn"), plan.Mode(0o600), plan.Secret(), plan.Notify("reload swanctl"))
		}
	}
	// R-IPSEC-14, R-IPSEC-15: where the tunnels' local address moves between nodes, the keepalived notify hook starts and stops charon with the role; the unit is
	// then not enabled at boot and its run state is left to the hook
	if m.IPsecGated() {
		p.AddService(ipsecUnit, "vpn", false, "")
		return
	}
	p.AddService(ipsecUnit, "vpn", true, "started")
}
