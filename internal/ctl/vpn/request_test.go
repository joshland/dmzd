// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
)

// Ports of tests/test_ctl_vpn.py Requests and Approve (R-ENR-7, R-ENR-8, R-CLI-30).

func (e *env) reqFile(name, tunnel string, created int64) (path, pub string) {
	e.t.Helper()
	pub = genkey(e.t)
	r, err := enrol.NewRequest(name, pub, tunnel, "", created)
	if err != nil {
		e.t.Fatal(err)
	}
	path = filepath.Join(e.root, name+".req")
	os.WriteFile(path, []byte(r.Encode()+"\n"), 0o644)
	return
}

func (e *env) storedPath(name string) string {
	return filepath.Join(e.root, "var/lib/dmz/vpn/requests", name+".req.json")
}

func TestRequest_RENR7_ImportListShowDeny(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	path, pub := e.reqFile("newdev", "wgr0", testNow.Unix())
	f, _ := enrol.Fingerprint(pub)
	out := e.ok("vpn", "request", "import", path)
	if out != "stored request 'newdev'  fingerprint "+f+"\ncompare the fingerprint with the client, then: dmzctl vpn request approve newdev\n" {
		t.Errorf("out %q", out)
	}
	st, err := os.Stat(e.storedPath("newdev"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("stored: %v %v", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(e.storedPath("x"))); d.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", d.Mode())
	}
	out = e.ok("vpn", "request", "list")
	rx(t, out, `(?m)^NAME\s+TUNNEL\s+FINGERPRINT\s+RECEIVED\s+EXPIRES IN$`)
	rx(t, out, `newdev\s+wgr0\s+`+f+`\s+0s ago\s+7d00h`)
	out = e.ok("vpn", "request", "show", "newdev")
	has(t, out, "name:        newdev\n", "tunnel:      wgr0\n", "public key:  "+pub, "fingerprint: "+f, "comment:     -")
	e.ok("vpn", "request", "deny", "newdev")
	if _, err := os.Stat(e.storedPath("newdev")); err == nil {
		t.Error("request left")
	}
	has(t, e.ok("vpn", "request", "list"), "no pending requests")
}

func TestRequest_RENR7_Stdin(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	path, _ := e.reqFile("fromstdin", "wgr0", testNow.Unix())
	b, _ := os.ReadFile(path)
	e.stdin = string(b)
	e.ok("vpn", "request", "import", "-")
	has(t, e.ok("vpn", "request", "list"), "fromstdin")
}

func TestRequest_RENR7_Rejections(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	path, pub := e.reqFile("newdev", "wgr0", testNow.Unix())
	e.ok("vpn", "request", "import", path)
	e.bad("a request named 'newdev' is already pending (`dmzctl vpn request deny newdev` to discard it)", "vpn", "request", "import", path)
	e.bad("same public key is already in pending request 'newdev'", "vpn", "request", "add", "--name", "other", "--pubkey", pub, "--tunnel", "wgr0")
	p2, _ := e.reqFile("josh-laptop", "wgr0", testNow.Unix())
	e.bad("a peer named 'josh-laptop' already exists", "vpn", "request", "import", p2)
	e.bad("public key already registered to peer 'josh-laptop'", "vpn", "request", "add", "--name", "clone", "--pubkey", e.peerKeys()["josh-laptop"])
	old, _ := e.reqFile("old", "wgr0", testNow.Unix()-8*86400)
	e.bad("request is older than 7 days; ask the client to send a new one", "vpn", "request", "import", old)
	os.WriteFile(filepath.Join(e.root, "bad.req"), []byte("dmz-req1:garbage!!"), 0o644)
	e.bad("bad request:", "vpn", "request", "import", filepath.Join(e.root, "bad.req"))
	e.bad("cannot read "+filepath.Join(e.root, "missing")+": No such file or directory", "vpn", "request", "import", filepath.Join(e.root, "missing"))
	e.bad("no pending request 'ghost' (see `dmzctl vpn request list`)", "vpn", "request", "show", "ghost")
	e.bad("no pending request 'ghost'", "vpn", "request", "approve", "ghost", "--no-apply")
	e.bad("not a WireGuard key", "vpn", "request", "add", "--name", "bad", "--pubkey", "nokey")
}

func TestRequest_RENR7_AddWarnsUnknownTunnel(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	rc, _, errs := e.run("vpn", "request", "add", "--name", "phone", "--pubkey", genkey(t), "--tunnel", "nowhere", "--comment", "my phone")
	if rc != 0 || !strings.Contains(errs, "warning: tunnel 'nowhere' is not in the config; choose one with approve --tunnel") {
		t.Errorf("rc=%d %s", rc, errs)
	}
	has(t, e.ok("vpn", "request", "show", "phone"), `comment:     my phone`, "tunnel:      nowhere")
}

func TestRequest_RENR7_ExpiredPurgedAndNotApprovable(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	path, _ := e.reqFile("aged", "wgr0", testNow.Unix())
	e.ok("vpn", "request", "import", path)
	b, _ := os.ReadFile(e.storedPath("aged"))
	r, _ := enrol.ParseStored(b)
	r.Created = testNow.Unix() - 8*86400
	os.WriteFile(e.storedPath("aged"), enrol.MarshalStored(r), 0o600)
	e.bad("request 'aged' expired (older than 7 days); ask the client to send a new one", "vpn", "request", "approve", "aged", "--no-apply")
	e.bad("expired", "vpn", "request", "show", "aged")
	has(t, e.ok("vpn", "request", "list"), "no pending requests")
	if _, err := os.Stat(e.storedPath("aged")); err == nil {
		t.Error("list did not purge")
	}
	// deny works on an expired one
	os.WriteFile(e.storedPath("aged"), enrol.MarshalStored(r), 0o600)
	e.ok("vpn", "request", "deny", "aged")
}

func TestRequest_RENR7_Corrupt(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	os.MkdirAll(filepath.Dir(e.storedPath("x")), 0o700)
	os.WriteFile(e.storedPath("broken"), []byte("{"), 0o600)
	e.bad("request 'broken' is corrupt: not valid JSON", "vpn", "request", "show", "broken")
	has(t, e.ok("vpn", "request", "list"), "no pending requests")
}

func (e *env) approve(name string, extra ...string) (enrol.Response, string) {
	e.t.Helper()
	out := filepath.Join(e.root, name+".resp")
	e.ok(append([]string{"vpn", "request", "approve", name, "--no-apply", "--out", out}, extra...)...)
	b, err := os.ReadFile(out)
	if err != nil {
		e.t.Fatal(err)
	}
	r, err := enrol.DecodeResponse(string(b))
	if err != nil {
		e.t.Fatal(err)
	}
	return r, out
}

func (e *env) importReq(name, tunnel string) string {
	e.t.Helper()
	path, pub := e.reqFile(name, tunnel, testNow.Unix())
	e.ok("vpn", "request", "import", path)
	return pub
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestApprove_RENR8_FullFlow(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	pub := e.importReq("newdev", "wgr0")
	out := filepath.Join(e.root, "newdev.resp")
	rc, so, se := e.run("vpn", "request", "approve", "newdev", "--no-apply", "--out", out)
	if rc != 0 {
		t.Fatalf("%d %s %s", rc, so, se)
	}
	f, _ := enrol.Fingerprint(pub)
	sf, _ := enrol.Fingerprint(e.keys["wgr0"])
	has(t, so, "approving 'newdev' into tunnel wgr0 as 10.99.0.4/24\nfingerprint "+f+"  (must match what the client read out)\neffective access:\n  default: deny\n",
		"  internet: no", "added peer 'newdev' to wgr0", "not applied (--no-apply)", "response written to "+out)
	if se != "server fingerprint (tell the client): "+sf+"\n" {
		t.Errorf("stderr %q", se)
	}
	b, _ := os.ReadFile(out)
	resp, err := enrol.DecodeResponse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Address != "10.99.0.4/24" || resp.Tunnel != "wgr0" || resp.Endpoint != "vpn.example.net:51820" || resp.ServerPublicKey != e.keys["wgr0"] ||
		strings.Join(resp.DNS, ",") != "10.10.0.254" || !contains(resp.AllowedIPs, "10.99.0.0/24") || !contains(resp.AllowedIPs, "10.10.0.0/24") || contains(resp.AllowedIPs, "0.0.0.0/0") {
		t.Errorf("response %+v", resp)
	}
	st, _ := os.Stat(out)
	if st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}
	p := findPeer(e.doc(), "newdev").p
	if len(p.Keys()) != 3 || gstr(p, "ip") != "10.99.0.4" || gstr(p, "public_key") != pub {
		t.Errorf("peer %v", p.Keys())
	}
	e.valid()
	if _, err := os.Stat(e.storedPath("newdev")); err == nil {
		t.Error("request not removed")
	}
	if _, err := os.Stat(e.cfg + ".bak"); err != nil {
		t.Error("no backup")
	}
}

func TestApprove_RENR8_StdoutBlobAndApply(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("tostdout", "wgr0")
	out := e.ok("vpn", "request", "approve", "tostdout", "--no-apply")
	var blob string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "dmz-resp1:") {
			blob = l
		}
	}
	r, err := enrol.DecodeResponse(blob)
	if err != nil || r.Name != "tostdout" {
		t.Errorf("blob %q: %v", blob, err)
	}
	if !strings.Contains(out, "\n\ndmz-resp1:") {
		t.Error("blob not after an empty line")
	}
	// without --no-apply the full apply runs
	e.importReq("applied", "wgr0")
	e.ok("vpn", "request", "approve", "applied")
}

func TestApprove_RENR8_InternetConfirmation(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("netuser", "wgr0")
	e.bad("not approved (use --yes to confirm non-interactively)", "vpn", "request", "approve", "netuser", "--internet", "--no-apply")
	if findPeer(e.doc(), "netuser") != nil {
		t.Error("peer added")
	}
	if _, err := os.Stat(e.storedPath("netuser")); err != nil {
		t.Error("request gone")
	}
	e.tty, e.stdin = true, "y\n"
	resp, _ := e.approve("netuser", "--internet")
	if !contains(resp.AllowedIPs, "0.0.0.0/0") {
		t.Errorf("allowed %v", resp.AllowedIPs)
	}
}

func TestApprove_RENR8_InternetYesCopiesTunnelPolicy(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("netuser", "wgr0")
	e.approve("netuser", "--internet", "--yes")
	p := findPeer(e.doc(), "netuser").p
	pol := gmap(gget(p, "policy"))
	rules := glist(gget(pol, "rules"))
	var got []string
	for _, r := range rules {
		got = append(got, gstr(gmap(r), "action")+" "+gstr(gmap(r), "to"))
	}
	if !contains(got, "permit internet") || !contains(got, "permit lan") || gstr(pol, "egress_ip") != "203.0.113.6" {
		t.Errorf("policy %v %v", got, pol)
	}
	e.valid()
	var net *struct{}
	_ = net
	m := e.model()
	for _, pp := range m.Tunnel("wgr0").Peers {
		if pp.Name == "netuser" && !m.Tunnel("wgr0").EffectivePolicy(pp).HasInternet() {
			t.Error("no internet")
		}
	}
}

func TestApprove_RENR8_PolicyOption(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("allower", "wgr0")
	resp, _ := e.approve("allower", "--policy", "default:allow")
	if gstr(gmap(gget(findPeer(e.doc(), "allower").p, "policy")), "default") != "allow" || !contains(resp.AllowedIPs, "10.10.0.0/24") {
		t.Errorf("peer %v", findPeer(e.doc(), "allower").p)
	}
	e.valid()
	e.importReq("x2", "wgr0")
	e.bad("--policy must be 'default:allow' or 'default:deny'", "vpn", "request", "approve", "x2", "--policy", "nonsense", "--no-apply")
}

func TestApprove_RENR8_ExplicitIP(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("fixed", "wgr0")
	resp, _ := e.approve("fixed", "--ip", "10.99.0.50")
	if resp.Address != "10.99.0.50/24" {
		t.Errorf("address %s", resp.Address)
	}
	e.importReq("second", "wgr0")
	for _, c := range []struct{ ip, msg string }{
		{"10.99.0.50", "--ip: 10.99.0.50 is already in use"}, {"10.1.1.1", "--ip: 10.1.1.1 is outside the tunnel subnet 10.99.0.0/24"},
		{"10.99.0.1", "already in use"}, {"zzz", "--ip: 'zzz' is not an IPv4 address"},
	} {
		e.bad(c.msg, "vpn", "request", "approve", "second", "--ip", c.ip, "--no-apply")
	}
}

func TestApprove_RENR8_TunnelSelection(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("notunnel", "")
	e.bad("the request names no tunnel; use --tunnel (wgr0, branch1)", "vpn", "request", "approve", "notunnel", "--no-apply")
	e.bad("unknown tunnel 'nope'", "vpn", "request", "approve", "notunnel", "--tunnel", "nope", "--no-apply")
	if resp, _ := e.approve("notunnel", "--tunnel", "wgr0"); resp.Tunnel != "wgr0" {
		t.Errorf("tunnel %s", resp.Tunnel)
	}
}

func TestApprove_RENR8_MissingServerKey(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("e1", "wgr0")
	p := filepath.Join(e.root, "etc/dmz/wg/wgr0/public.key")
	os.Remove(p)
	e.bad("no server key at "+p+"; run `dmzctl apply` first (the role creates it)", "vpn", "request", "approve", "e1", "--no-apply")
	if findPeer(e.doc(), "e1") != nil {
		t.Error("config changed")
	}
}

func TestApprove_RENR8_DryRunAndPSK(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.importReq("dry", "wgr0")
	before, _ := os.ReadFile(e.cfg)
	out := e.ok("vpn", "request", "approve", "dry", "--dry-run", "--psk")
	if after, _ := os.ReadFile(e.cfg); string(after) != string(before) {
		t.Error("dry-run wrote")
	}
	has(t, out, "--- current", "+++ proposed", "+      - name: dry")
	if _, err := os.Stat(e.storedPath("dry")); err != nil {
		t.Error("request gone")
	}
	psk := filepath.Join(e.root, "etc/dmz/wg/wgr0/dry.psk")
	if _, err := os.Stat(psk); err == nil {
		t.Error("psk written on dry-run")
	}
	if strings.Contains(out, "dmz-resp1:") {
		t.Error("blob printed on dry-run")
	}
	e.importReq("withpsk", "wgr0")
	k := genkey(t)
	e.r.On(`^wg genpsk$`, apply.Result{Stdout: k + "\n"})
	resp, out2 := e.approve("withpsk", "--psk")
	pf := filepath.Join(e.root, "etc/dmz/wg/wgr0/withpsk.psk")
	b, _ := os.ReadFile(pf)
	st, _ := os.Stat(pf)
	so, _ := os.Stat(out2)
	if string(b) != k+"\n" || resp.PSK != k || st.Mode().Perm() != 0o600 || so.Mode().Perm() != 0o600 {
		t.Errorf("psk %q resp %q modes %v %v", b, resp.PSK, st.Mode(), so.Mode())
	}
}

func TestApprove_RENR8_PoolFull(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	doc := e.doc()
	tun := findTunnel(doc, "wgr0").t
	tun.Set("address", "10.99.0.1/30")
	tun.Set("peers", []any{glist(gget(tun, "peers"))[0]})
	firstPeer(tun).Set("ip", "10.99.0.2")
	delKey(tun, "policy")
	text, _ := cliDump(doc)
	os.WriteFile(e.cfg, []byte(text), 0o644)
	e.valid()
	e.importReq("overflow", "wgr0")
	e.bad("tunnel subnet 10.99.0.0/30 is full", "vpn", "request", "approve", "overflow", "--no-apply")
}
