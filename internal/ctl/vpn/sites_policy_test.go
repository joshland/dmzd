// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
)

func (e *env) addSite(name string, extra ...string) string {
	e.t.Helper()
	pub := genkey(e.t)
	args := append([]string{"vpn", "site", "add", name, "--endpoint", name + ".example.org:51900", "--pubkey", pub, "--no-apply"}, extra...)
	e.ok(args...)
	e.valid()
	return pub
}

func firstPeer(t *config.Map) *config.Map { return gmap(glist(gget(t, "peers"))[0]) }

func TestSiteAdd_RVPN29(t *testing.T) {
	t.Run("new tunnel in the default namespace", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		pub := e.addSite("branch2", "--remote", "192.168.60.0/24,192.168.61.0/24")
		f := findTunnel(e.doc(), "branch2")
		if f.group != "s2s" || gstr(f.t, "address") != "172.31.0.1/30" || gstr(f.t, "listen_port") != "51822" {
			t.Errorf("tunnel %v in %s", f.t, f.group)
		}
		p := firstPeer(f.t)
		if gstr(p, "ip") != "172.31.0.2" || gstr(p, "public_key") != pub || len(glist(gget(p, "remote_prefixes"))) != 2 {
			t.Errorf("peer %v", p)
		}
		if _, ok := f.t.Get("isolate"); ok {
			t.Error("isolate set")
		}
	})
	t.Run("isolated", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.addSite("partnerb", "--remote", "192.168.70.0/24", "--isolate", "--ns", "iso")
		f := findTunnel(e.doc(), "partnerb")
		if f.group != "iso" || gget(f.t, "isolate") != true || gget(f.t, "transit") == nil {
			t.Errorf("tunnel %v", f.t)
		}
		if _, ok := f.ns.Get("transit"); ok {
			t.Error("isolated group has a transit")
		}
		if tn := e.model().Tunnel("partnerb"); !tn.Isolated || tn.Namespace != "iso-partnerb" {
			t.Errorf("model: %+v", tn)
		}
	})
	t.Run("existing tunnel", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.addSite("hub", "--remote", "192.168.80.0/24", "--address", "172.31.5.1/29")
		e.addSite("hub2", "--remote", "192.168.81.0/24", "--tunnel", "hub")
		f := findTunnel(e.doc(), "hub")
		if got := strings.Join(peerNames(f.t), ","); got != "hub,hub2" {
			t.Errorf("peers %s", got)
		}
		if gstr(gmap(glist(gget(f.t, "peers"))[1]), "ip") != "172.31.5.3" {
			t.Errorf("ip: %v", f.t)
		}
		e.bad("tunnel subnet 172.31.1.0/30 is full", "vpn", "site", "add", "extra", "--endpoint", "x.example.org:1", "--pubkey", genkey(t),
			"--remote", "192.168.82.0/24", "--tunnel", "branch1", "--no-apply")
	})
	t.Run("bird", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.addSite("branch3", "--remote", "192.168.90.0/24", "--bird", "--asn", "65030")
		p := firstPeer(findTunnel(e.doc(), "branch3").t)
		if gstr(p, "routing") != "bird" || gstr(p, "bgp_asn") != "65030" {
			t.Errorf("peer %v", p)
		}
	})
	t.Run("errors", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		pub := genkey(t)
		base := []string{"vpn", "site", "add", "bad1", "--endpoint", "x.example.org:1", "--pubkey", pub, "--no-apply"}
		cases := []struct {
			msg   string
			extra []string
		}{
			{"--remote nonsense", []string{"--remote", "nonsense"}},
			{"--remote needs at least one CIDR", []string{"--remote", ","}},
			{"--bird needs --asn (the remote AS number)", []string{"--remote", "192.168.9.0/24", "--bird"}},
			{"cannot be combined with --ns/--isolate", []string{"--remote", "192.168.9.0/24", "--tunnel", "branch1", "--isolate"}},
			{"unknown tunnel 'ghost'", []string{"--remote", "192.168.9.0/24", "--tunnel", "ghost"}},
			{"overlaps", []string{"--remote", "10.10.0.0/24"}},
		}
		for _, c := range cases {
			e.bad(c.msg, append(append([]string{}, base...), c.extra...)...)
		}
		e.bad("a peer named 'josh-laptop' already exists", "vpn", "site", "add", "josh-laptop", "--endpoint", "x.example.org:1", "--pubkey", pub,
			"--remote", "192.168.9.0/24", "--no-apply")
		e.valid()
	})
}

func TestSiteListShow_RCLI32(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	out := e.ok("vpn", "site", "list")
	rx(t, out, `branch1\s+branch1\s+s2s\s+branch\.example\.net:51821\s+192\.168\.50\.0/24\s+bird AS65010`)
	out = e.ok("vpn", "site", "show", "branch1")
	has(t, out, "192.168.50.0/24", "routing:     bird (AS65010, source 10.98.255.1)", "site:        branch1", "tunnel:      branch1 (namespace s2s)")
	e.bad("no site named 'josh-laptop'", "vpn", "site", "show", "josh-laptop")
}

func TestSiteShowRemote_RCLI33(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	out := e.ok("vpn", "site", "show", "branch1", "--remote")
	has(t, out, "PublicKey = "+e.keys["branch1"], "Endpoint = 203.0.113.3:51821", "AllowedIPs = 10.10.0.0/24, 10.10.1.0/24, 172.31.1.1/32, 10.98.255.1/32",
		"Address = 172.31.1.2/30", "ListenPort = 51821", "local 10.98.255.1 as 65001, neighbor 172.31.1.2 as 65010", "# --- BGP ---")
	if strings.HasSuffix(out, "\n\n") {
		t.Error("trailing blank line")
	}
	os.Remove(filepath.Join(e.root, "etc/dmz/wg/branch1/public.key"))
	has(t, e.ok("vpn", "site", "show", "branch1", "--remote"), "dmzctl apply")
}

func TestSiteRm_RVPN29(t *testing.T) {
	t.Run("cleans up", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.addSite("tmp1", "--remote", "192.168.60.0/24", "--isolate", "--ns", "iso")
		e.ok("vpn", "site", "rm", "tmp1", "--no-apply")
		if _, ok := gmap(gget(e.doc(), "vpn")).Get("iso"); ok {
			t.Error("group iso left")
		}
		e.valid()
		e.addSite("tmp2", "--remote", "192.168.61.0/24")
		e.ok("vpn", "site", "rm", "tmp2", "--no-apply")
		var names []string
		for _, tn := range tunnelsOf(e.doc()) {
			if tn.group == "s2s" {
				names = append(names, gstr(tn.t, "name"))
			}
		}
		if strings.Join(names, ",") != "branch1" {
			t.Errorf("s2s tunnels %v", names)
		}
		e.bad("no site named 'josh-laptop'", "vpn", "site", "rm", "josh-laptop", "--no-apply")
	})
	t.Run("shared tunnel keeps", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.addSite("hub", "--remote", "192.168.80.0/24", "--address", "172.31.5.1/29")
		e.addSite("hub2", "--remote", "192.168.81.0/24", "--tunnel", "hub")
		e.ok("vpn", "site", "rm", "hub2", "--no-apply")
		if got := peerNames(e.tunnelRaw("hub")); strings.Join(got, ",") != "hub" {
			t.Errorf("peers %v", got)
		}
		e.ok("vpn", "site", "rm", "hub", "--no-apply")
		if e.tunnelRaw("hub") != nil {
			t.Error("tunnel hub left")
		}
		e.valid()
	})
	t.Run("last site removes vpn", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		doc := e.doc()
		doc2 := doc
		delKey(doc2, "bird")
		vpn := gmap(gget(doc2, "vpn"))
		delKey(vpn, "remote")
		s2s := gmap(gget(vpn, "s2s"))
		delKey(s2s, "transit")
		tn := gmap(glist(gget(s2s, "tunnels"))[0])
		p := firstPeer(tn)
		delKey(p, "routing")
		delKey(p, "bgp_asn")
		tn.Set("isolate", true)
		tn.Set("transit", "10.98.255.0/30")
		text, _ := cliDump(doc2)
		os.WriteFile(e.cfg, []byte(text), 0o644)
		e.valid()
		e.ok("vpn", "site", "rm", "branch1", "--no-apply")
		if _, ok := e.doc().Get("vpn"); ok {
			t.Error("vpn key left")
		}
		e.valid()
	})
}

func (e *env) policyOf(t *testing.T, tunnel string) *config.Map {
	return gmap(gget(e.tunnelRaw(tunnel), "policy"))
}

func TestPolicyShow_RCLI32(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	out := e.ok("vpn", "policy", "show", "wgr0")
	has(t, out, "policy of tunnel wgr0\n  default: deny\n", "  1. deny 10.10.0.5/32", "  2. permit lan tcp/22,443", "  inbound default: deny", "egress_ip: 203.0.113.6   internet_allow_private: False")
	has(t, e.ok("vpn", "policy", "show", "bob-phone"), "policy of peer bob-phone\n", "permit internet")
	has(t, e.ok("vpn", "policy", "show", "josh-laptop"), "policy of peer josh-laptop (inherited from the tunnel)")
	e.bad("no tunnel or peer named 'ghost'", "vpn", "policy", "show", "ghost")
	has(t, e.ok("vpn", "policy", "show", "branch1", "--peer"), "peer branch1")
	has(t, e.ok("vpn", "policy", "show", "branch1"), "tunnel branch1")
}

func TestPolicySet_RCLI34(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "policy", "set", "wgr0", "--default", "allow", "--add-rule", "permit 192.168.9.0/24 udp/53", "--no-apply")
	rules := glist(gget(e.policyOf(t, "wgr0"), "rules"))
	last := gmap(rules[len(rules)-1])
	if gstr(last, "to") != "192.168.9.0/24" || gstr(last, "proto") != "udp" || gget(last, "ports").([]any)[0] != int64(53) || gstr(e.policyOf(t, "wgr0"), "default") != "allow" {
		t.Errorf("policy %v", e.policyOf(t, "wgr0"))
	}
	e.valid()
	e.ok("vpn", "policy", "set", "wgr0", "--del-rule", "1", "--del-rule", "2", "--no-apply")
	if n := len(glist(gget(e.policyOf(t, "wgr0"), "rules"))); n != 1 {
		t.Errorf("rules left: %d", n)
	}
	e.bad("--del-rule 9: there are 1 rule(s)", "vpn", "policy", "set", "wgr0", "--del-rule", "9", "--no-apply")
	e.bad("nothing to change (see --help)", "vpn", "policy", "set", "wgr0")
	rc, _, err := e.run("vpn", "policy", "set", "wgr0", "--del-rule", "x")
	if rc != 2 || !strings.Contains(err, "invalid int value: 'x'") {
		t.Errorf("rc=%d %s", rc, err)
	}
}

func TestPolicySet_RCLI34_Position(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "policy", "set", "wgr0", "--add-rule", "deny 10.10.0.99", "--position", "1", "--no-apply")
	r0 := gmap(glist(gget(e.policyOf(t, "wgr0"), "rules"))[0])
	if gstr(r0, "to") != "10.10.0.99" || gstr(r0, "action") != "deny" {
		t.Errorf("rule 1: %v", r0)
	}
	// several rules with one --position end up in reverse order
	e.ok("vpn", "policy", "set", "wgr0", "--add-rule", "deny 10.10.0.98", "--add-rule", "deny 10.10.0.97", "--position", "1", "--no-apply")
	rules := glist(gget(e.policyOf(t, "wgr0"), "rules"))
	if gstr(gmap(rules[0]), "to") != "10.10.0.97" || gstr(gmap(rules[1]), "to") != "10.10.0.98" {
		t.Errorf("order: %v", rules[:3])
	}
}

func TestPolicySet_RCLI34_Inbound(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "policy", "set", "wgr0", "--inbound-default", "deny", "--add-inbound-rule", "permit lan tcp/3389", "--no-apply")
	inb := gmap(gget(e.policyOf(t, "wgr0"), "inbound"))
	r := gmap(glist(gget(inb, "rules"))[0])
	if gstr(r, "from") != "lan" || gstr(r, "proto") != "tcp" {
		t.Errorf("inbound %v", inb)
	}
	e.valid()
	e.ok("vpn", "policy", "set", "wgr0", "--del-inbound-rule", "1", "--no-apply")
	if n := len(glist(gget(gmap(gget(e.policyOf(t, "wgr0"), "inbound")), "rules"))); n != 0 {
		t.Errorf("inbound rules: %d", n)
	}
	e.bad("--del-inbound-rule 3: there are 0 inbound rule(s)", "vpn", "policy", "set", "wgr0", "--del-inbound-rule", "3", "--no-apply")
}

func TestPolicySet_RCLI34_EgressAndValidator(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "policy", "set", "bob-phone", "--peer", "--egress-ip", "203.0.113.3", "--no-apply")
	e.bad("shared (ha.vip)", "vpn", "policy", "set", "bob-phone", "--peer", "--egress-ip", "8.8.8.8", "--no-apply")
	e.ok("vpn", "policy", "set", "bob-phone", "--peer", "--egress-ip", "none", "--no-apply")
	e.valid()
	e.bad("no 'permit to: internet'", "vpn", "policy", "set", "josh-laptop", "--peer", "--egress-ip", "203.0.113.3", "--no-apply")
	e.ok("vpn", "policy", "set", "josh-laptop", "--peer", "--add-rule", "permit internet tcp/80,443", "--internet-allow-private", "true", "--no-apply")
	pol := gmap(gget(findPeer(e.doc(), "josh-laptop").p, "policy"))
	if gget(pol, "internet_allow_private") != true || len(glist(gget(pol, "rules"))) != 1 {
		t.Errorf("policy %v", pol)
	}
	e.valid()
	e.bad("unknown 'nowhere'", "vpn", "policy", "set", "wgr0", "--add-rule", "permit nowhere", "--no-apply")
	e.bad("ports", "vpn", "policy", "set", "wgr0", "--add-rule", "permit lan tcp/99999", "--no-apply")
	out := e.ok("vpn", "policy", "set", "wgr0", "--default", "allow", "--dry-run")
	has(t, out, "+        default: allow")
}

func TestParseRuleText_RCLI34(t *testing.T) {
	for _, c := range []struct{ in, field, want, err string }{
		{"permit lan tcp/22,443", "to", "action=permit to=lan proto=tcp ports=[22 443]", ""},
		{"deny 10.0.0.5", "to", "action=deny to=10.0.0.5", ""},
		{"permit internet tcp/80-90", "to", "action=permit to=internet proto=tcp ports=[80-90]", ""},
		{"permit lan icmp", "from", "action=permit from=lan proto=icmp", ""},
		{"permit", "to", "", "rule 'permit': expected 'permit|deny TARGET [proto[/ports]]'"},
		{"a b c d", "to", "", "expected"},
		{"allow lan", "to", "", "rule 'allow lan': action must be permit or deny"},
		{"permit lan sctp", "to", "", "protocol must be tcp, udp or icmp"},
		{"permit lan tcp/x", "to", "", "rule 'permit lan tcp/x': bad port 'x'"},
	} {
		r, err := ParseRuleText(c.in, c.field)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: err %v want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		var parts []string
		for _, k := range r.Keys() {
			v, _ := r.Get(k)
			parts = append(parts, k.(string)+"="+strings.ReplaceAll(sprint(v), ",", ""))
		}
		if got := strings.Join(parts, " "); got != c.want {
			t.Errorf("%q: %s want %s", c.in, got, c.want)
		}
	}
}

func TestKeyShow_RCLI32(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	out := e.ok("vpn", "key", "show-public", "wgr0")
	f, _ := enrol.Fingerprint(e.keys["wgr0"])
	if out != e.keys["wgr0"]+"\nfingerprint: "+f+"\n" {
		t.Errorf("out %q", out)
	}
	e.bad("unknown tunnel 'ghost' (have: wgr0, branch1)", "vpn", "key", "show-public", "ghost")
	os.Remove(filepath.Join(e.root, "etc/dmz/wg/wgr0/public.key"))
	e.bad("run `dmzctl apply` first (the role creates it)", "vpn", "key", "show-public", "wgr0")
}

func (e *env) wgGen() (priv, pub string) {
	priv, pub = genkey(e.t), genkey(e.t)
	e.r.On(`^wg genkey$`, apply.Result{Stdout: priv + "\n"})
	e.r.On(`^wg pubkey$`, apply.Result{Stdout: pub + "\n"})
	return
}

func TestKeyRotate_RVPN31(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.bad("same tunnel key", "vpn", "key", "rotate", "wgr0", "--no-apply")
	kd := filepath.Join(e.root, "etc/dmz/wg/wgr0")
	oldPriv, _ := os.ReadFile(filepath.Join(kd, "private.key"))
	priv, pub := e.wgGen()
	rc, out, errs := e.run("vpn", "key", "rotate", "wgr0", "--force", "--no-apply")
	if rc != 0 {
		t.Fatalf("rc=%d %s %s", rc, out, errs)
	}
	has(t, out, "new server key for wgr0: "+pub, "fingerprint: ", "not applied (--no-apply); run `dmzctl apply --tags vpn`, then `systemctl reload-or-restart dmz-vpn@remote`")
	has(t, errs, "every peer must be given the new server public key")
	if b, _ := os.ReadFile(filepath.Join(kd, "private.key")); string(b) != priv+"\n" {
		t.Errorf("private.key %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(kd, "private.key.prev")); string(b) != string(oldPriv) {
		t.Errorf("prev %q", b)
	}
	st, _ := os.Stat(filepath.Join(kd, "private.key"))
	st2, _ := os.Stat(filepath.Join(kd, "public.key"))
	if st.Mode().Perm() != 0o600 || st2.Mode().Perm() != 0o644 {
		t.Errorf("modes %v %v", st.Mode(), st2.Mode())
	}
	if len(e.r.Ran("systemctl")) != 0 {
		t.Error("reloaded under --no-apply")
	}
}

func TestKeyRotate_RVPN31_ApplyAndReload(t *testing.T) {
	for _, keep := range []bool{false, true} {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.wgGen()
		args := []string{"vpn", "key", "rotate", "wgr0", "--force"}
		if keep {
			args = append(args, "--keep-old")
		}
		rc, out, errs := e.run(args...)
		if rc != 0 {
			t.Fatalf("rc=%d\n%s\n%s", rc, out, errs)
		}
		if got := e.r.Ran("systemctl reload-or-restart dmz-vpn@remote.service"); len(got) != 1 {
			t.Errorf("reload: %v", e.r.Log)
		}
		has(t, out, "reloaded dmz-vpn@remote: wgr0 now uses the new key")
		_, err := os.Stat(filepath.Join(e.root, "etc/dmz/wg/wgr0/private.key.prev"))
		if keep != (err == nil) {
			t.Errorf("keep=%v prev exists=%v", keep, err == nil)
		}
	}
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.wgGen()
	e.r.On(`^systemctl reload-or-restart`, apply.Result{Code: 1, Stderr: "Unit not found\n"})
	rc, _, errs := e.run("vpn", "key", "rotate", "wgr0", "--force")
	if rc != 1 || !strings.Contains(errs, "warning: could not reload dmz-vpn@remote: Unit not found; the tunnel still uses the old key") {
		t.Errorf("rc=%d %s", rc, errs)
	}
}
