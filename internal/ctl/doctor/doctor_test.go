// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// The fixture is the vip-ha example (HA on, a static WAN) with two site tunnels appended, so the key checks have something to read. The tests
// run under a temporary DMZ_ROOT, so every /etc, /run and /var path lands there.

const tunnels = `
vpn:
  remote:
    transit: 10.99.255.0/30
    tunnels:
      - name: s2s-a
        listen_port: 51841
        address: 172.31.11.1/30
      - name: s2s-b
        listen_port: 51842
        address: 172.31.12.1/30
`

const pubA = "AAAA-public-key-of-s2s-a"
const pubB = "BBBB-public-key-of-s2s-b"

type fixture struct {
	root, cfg string
}

func newFixture(t *testing.T, cfgExtra string) fixture {
	t.Helper()
	root := t.TempDir()
	example, err := testutil.ReadExample(filepath.Join(exampleDir(t), "vip-ha", "node-a.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, append(example, []byte(cfgExtra)...), 0o644); err != nil {
		t.Fatal(err)
	}
	f := fixture{root: root, cfg: cfg}
	// a healthy node by default: guard ready, VRRP MASTER, the HA secret 0600, both tunnels with their keys 0600 and public keys
	f.write(t, "/run/dmz/ha.guard", `{"phase":"ready","ready":true}`, 0o644)
	f.write(t, "/run/dmz/ha.state", "MASTER\n", 0o644)
	f.write(t, "/etc/dmz/ha/vrrp.secret", "secret", 0o600)
	f.write(t, "/etc/dmz/ha/sync.key", "sync-key-material", 0o600) // referenced by the document: a doctor run that finds it unset warns (Q-SEC-4)
	for name, pub := range map[string]string{"s2s-a": pubA, "s2s-b": pubB} {
		f.write(t, "/etc/dmz/wg/"+name+"/private.key", "private-"+name, 0o600)
		f.write(t, "/etc/dmz/wg/"+name+"/public.key", pub+"\n", 0o644)
	}
	if err := applied.Write(cfg, filepath.Join(root, applied.File), time.Now()); err != nil { // a healthy node has a confirmed apply on record (R-CLI-61)
		t.Fatal(err)
	}
	return f
}

func (f fixture) write(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(f.root, strings.TrimLeft(path, "/"))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(filepath.Join(f.root, strings.TrimLeft(path, "/"))); err != nil {
		t.Fatal(err)
	}
}

func exampleDir(t *testing.T) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(here), "..", "..", "..", "examples")
}

// find returns the finding of a check (the first with that name), or fails.
func find(t *testing.T, fs []Finding, check string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Check == check {
			return f
		}
	}
	t.Fatalf("no finding %q in %+v", check, fs)
	return Finding{}
}

// digest is the peer's answer format: the SHA-256 (hex) of the public key text, as api.PublicKeyDigests computes it.
func digest(pub string) string {
	sum := sha256.Sum256([]byte(pub))
	return hex.EncodeToString(sum[:])
}

func peerSame() func() (map[string]string, error) {
	return func() (map[string]string, error) {
		return map[string]string{"s2s-a": digest(pubA), "s2s-b": digest(pubB)}, nil
	}
}

func TestDiagnoseHealthy(t *testing.T) {
	f := newFixture(t, tunnels)
	fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: zonesOfFile(t, f.cfg)})
	if code := exitCode(fs); code != 0 {
		t.Fatalf("healthy node: exit %d, findings %+v", code, fs)
	}
	find(t, fs, "ha.guard")
	if got := find(t, fs, "ha.keys s2s-a"); got.Level != OK {
		t.Errorf("matching key: %+v", got)
	}
}

func TestDiagnoseCases(t *testing.T) {
	type tc struct {
		name   string
		mutate func(t *testing.T, f fixture)
		peer   func() (map[string]string, error)
		check  string
		level  Level
		alert  string
		code   int
		noPeer bool // no peer client at all (Env.PeerKeys nil)
	}
	missingPeer := func() (map[string]string, error) { return map[string]string{"s2s-a": digest(pubA)}, nil }
	differs := func() (map[string]string, error) {
		return map[string]string{"s2s-a": digest(pubA), "s2s-b": digest("CCCC-other")}, nil
	}
	unreachable := func() (map[string]string, error) { return nil, errors.New("connection refused") }
	cases := []tc{
		{name: "guard missing", mutate: func(t *testing.T, f fixture) { f.remove(t, "/run/dmz/ha.guard") }, check: "ha.guard", level: Warn, code: 1},
		{name: "guard not ready", mutate: func(t *testing.T, f fixture) {
			f.write(t, "/run/dmz/ha.guard", `{"phase":"wait_primary","ready":false,"reason":"no peer"}`, 0o644)
		}, check: "ha.guard", level: Warn, code: 1},
		{name: "link down", mutate: func(t *testing.T, f fixture) {
			f.write(t, "/run/dmz/ha.guard", `{"phase":"link_down","ready":false}`, 0o644)
		}, check: "ha.guard", level: Defect, alert: "AL-HA-2", code: 2},
		{name: "flapping path alarm AL-HA-25", mutate: func(t *testing.T, f fixture) {
			f.write(t, "/run/dmz/ha.guard", `{"phase":"ready","ready":true,"damping":{"alarms":[{"id":"AL-HA-25","subject":"ha_link"}]}}`, 0o644)
		}, check: "ha.flap", level: Warn, alert: "AL-HA-25", code: 1},
		{name: "role rate alarm AL-HA-30", mutate: func(t *testing.T, f fixture) {
			f.write(t, "/run/dmz/ha.guard", `{"phase":"ready","ready":true,"damping":{"alarms":[{"id":"AL-HA-30","subject":"role changes"}]}}`, 0o644)
		}, check: "ha.rolerate", level: Defect, alert: "AL-HA-30", code: 2},
		{name: "VRRP FAULT", mutate: func(t *testing.T, f fixture) { f.write(t, "/run/dmz/ha.state", "FAULT\n", 0o644) },
			check: "ha.vrrp", level: Defect, alert: "AL-HA-20", code: 2},
		{name: "VRRP BACKUP is fine", mutate: func(t *testing.T, f fixture) { f.write(t, "/run/dmz/ha.state", "BACKUP\n", 0o644) },
			check: "ha.vrrp", level: OK, code: 0},
		{name: "secret readable by others", mutate: func(t *testing.T, f fixture) { f.write(t, "/etc/dmz/ha/vrrp.secret", "secret", 0o644) },
			check: "ha.secret", level: Defect, code: 2},
		{name: "private key missing", mutate: func(t *testing.T, f fixture) { f.remove(t, "/etc/dmz/wg/s2s-b/private.key") },
			check: "key s2s-b", level: Defect, alert: "AL-WG-1", code: 2},
		{name: "public key missing", mutate: func(t *testing.T, f fixture) { f.remove(t, "/etc/dmz/wg/s2s-a/public.key") },
			check: "key s2s-a", level: Warn, alert: "AL-WG-3", code: 1},
		{name: "private key mode", mutate: func(t *testing.T, f fixture) {
			f.write(t, "/etc/dmz/wg/s2s-a/private.key", "private-s2s-a", 0o640)
		}, check: "key s2s-a", level: Defect, alert: "AL-WG-2", code: 2},
		{name: "peer key differs", peer: differs, check: "ha.keys s2s-b", level: Warn, alert: "AL-HA-11", code: 1},
		{name: "peer lacks a tunnel", peer: missingPeer, check: "ha.keys s2s-b", level: Warn, alert: "AL-HA-11", code: 1},
		{name: "peer unreachable", peer: unreachable, check: "ha.keys", level: Warn, code: 1},
		{name: "no peer client", noPeer: true, check: "ha.keys", level: Warn, code: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, tunnels)
			if c.mutate != nil {
				c.mutate(t, f)
			}
			peer := c.peer
			if peer == nil {
				peer = peerSame()
			}
			env := Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peer, PeerZones: zonesOfFile(t, f.cfg)}
			if c.noPeer {
				env.PeerKeys = nil
			}
			fs := Diagnose(env)
			got := find(t, fs, c.check)
			if got.Level != c.level || got.Alert != c.alert {
				t.Errorf("%s: got %s %q, want %s %q (findings %+v)", c.check, got.Level, got.Alert, c.level, c.alert, fs)
			}
			if code := exitCode(fs); code != c.code {
				t.Errorf("exit %d, want %d", code, c.code)
			}
		})
	}
}

func TestDiagnoseKeyMismatchNeverRepairs(t *testing.T) {
	f := newFixture(t, tunnels)
	before, err := os.ReadFile(filepath.Join(f.root, "etc/dmz/wg/s2s-b/private.key"))
	if err != nil {
		t.Fatal(err)
	}
	Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: func() (map[string]string, error) {
		return map[string]string{"s2s-a": digest(pubA), "s2s-b": digest("CCCC-other")}, nil
	}})
	after, err := os.ReadFile(filepath.Join(f.root, "etc/dmz/wg/s2s-b/private.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("doctor changed a key file: it is read-only")
	}
}

func TestDiagnoseBrokenConfig(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, []byte("schema_version: 1\nhostname: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Diagnose(Env{Root: root, ConfigPath: cfg})
	if len(fs) != 1 || fs[0].Check != "config" || fs[0].Level != Defect {
		t.Fatalf("broken config: %+v", fs)
	}
	if exitCode(fs) != 2 {
		t.Fatalf("broken config exit %d, want 2", exitCode(fs))
	}
}

// TestDiagnose_RSEC41_FlatSecretPathIsNamed: a config from before Q-SEC-3 names /etc/dmz/ha.secret; the doctor says what to run (and the config check says it is invalid).
func TestDiagnose_RSEC41_FlatSecretPathIsNamed(t *testing.T) {
	f := newFixture(t, "")
	b, _ := os.ReadFile(f.cfg)
	if err := os.WriteFile(f.cfg, []byte(strings.Replace(string(b), "/etc/dmz/ha/vrrp.secret", "/etc/dmz/ha.secret", -1)), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg})
	var got *Finding
	for i := range fs {
		if fs[i].Check == "secrets.layout" {
			got = &fs[i]
		}
	}
	if got == nil || got.Level != Defect || !strings.Contains(got.Text, "dmzctl secret migrate") || !strings.Contains(got.Text, "/etc/dmz/ha/") {
		t.Fatalf("findings %+v", fs)
	}
	if exitCode(fs) != 2 {
		t.Errorf("exit %d", exitCode(fs))
	}
}

func TestStandaloneSkipsHA(t *testing.T) {
	root := t.TempDir()
	example, err := testutil.ReadExample(filepath.Join(exampleDir(t), "standalone", "node.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, example, 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Diagnose(Env{Root: root, ConfigPath: cfg})
	for _, f := range fs {
		if strings.HasPrefix(f.Check, "ha.") {
			t.Fatalf("standalone node ran an HA check: %+v", f)
		}
	}
}

func TestExitCode(t *testing.T) {
	cases := []struct {
		fs   []Finding
		want int
	}{
		{nil, 0},
		{[]Finding{{Level: OK}}, 0},
		{[]Finding{{Level: OK}, {Level: Warn}}, 1},
		{[]Finding{{Level: Warn}, {Level: Defect}}, 2},
	}
	for _, c := range cases {
		if got := exitCode(c.fs); got != c.want {
			t.Errorf("%+v: exit %d, want %d", c.fs, got, c.want)
		}
	}
}

// Q-CFG-4: a dangerous sysctl override in effect is a doctor warning, a critical one says CRITICAL; none gives no row.
func TestCheckSysctl_QCFG4(t *testing.T) {
	m := &model.Model{Sysctl: &sysctl.Section{Dangerous: map[string]any{"a": 0, "b": 1}}, SysctlAlerts: []sysctl.Finding{
		{Path: "sysctl.dangerous", Key: "a", Severity: sysctl.SevCritical}, {Path: "sysctl.dangerous", Key: "b", Severity: sysctl.SevWarning}}}
	fs := checkSysctl(m)
	if len(fs) != 2 || fs[0].Level != Warn || fs[0].Check != "sysctl" || !strings.Contains(fs[0].Text, "CRITICAL") || !strings.Contains(fs[1].Text, "b=1") {
		t.Errorf("findings %+v", fs)
	}
	if got := checkSysctl(&model.Model{}); got != nil {
		t.Errorf("no section: %+v", got)
	}
}

// zonesOfFile is a peer whose shared zone keys equal the file's own.
func zonesOfFile(t *testing.T, path string) func() (api.ZoneSet, error) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zs, err := api.ZonesOf(b)
	if err != nil {
		t.Fatal(err)
	}
	return func() (api.ZoneSet, error) { return zs, nil }
}

// Q-HA-11: a shared zone key that differs from the peer's is a defect (AL-HA-14); a peer that cannot be asked is a warning.
func TestDiagnose_QHA11_ZoneMismatch(t *testing.T) {
	f := newFixture(t, tunnels)
	b, _ := os.ReadFile(f.cfg)
	own, err := api.ZonesOf(b)
	if err != nil || len(own) == 0 {
		t.Fatalf("no zones in the fixture: %v", err)
	}
	var zone string
	for z := range own {
		zone = z
	}
	cases := []struct {
		name  string
		peer  func() (api.ZoneSet, error)
		level Level
		alert string
	}{
		{"equal", func() (api.ZoneSet, error) { return own, nil }, OK, ""},
		{"one key differs", func() (api.ZoneSet, error) {
			z := api.ZoneSet{zone: map[string]string{}}
			for k, v := range own[zone] {
				z[zone][k] = v
			}
			z[zone]["dhcp"] = "enabled: true\nreservations:\n  - {hostname: x, mac: \"aa:bb:cc:00:00:09\", ip: 10.10.0.9}\n"
			return z, nil
		}, Defect, "AL-HA-14"},
		{"peer lacks the zone", func() (api.ZoneSet, error) { return api.ZoneSet{}, nil }, Defect, "AL-HA-14"},
		{"peer unreachable", func() (api.ZoneSet, error) { return nil, os.ErrNotExist }, Warn, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: c.peer})
			var got *Finding
			for i := range fs {
				if strings.HasPrefix(fs[i].Check, "ha.zones") {
					got = &fs[i]
				}
			}
			if got == nil || got.Level != c.level || got.Alert != c.alert {
				t.Errorf("got %+v, want %s %q (findings %+v)", got, c.level, c.alert, fs)
			}
		})
	}
}

// sharedOfFile is a peer whose shared sections are the file's own, with one section's text replaced when edit names it.
func sharedOfFile(t *testing.T, path, section, text string) func() (api.Shared, error) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := api.SharedSectionsOf(b)
	if err != nil {
		t.Fatal(err)
	}
	if section != "" {
		sec[section] = text
	}
	return func() (api.Shared, error) {
		return api.Shared{Sections: sec, PairProtocol: pairing.ProtocolVersion, DmzdVersion: version.Version}, nil
	}
}

// Q-HA-12: a shared section that differs from the peer's is AL-HA-15 (defect); equal is ok; an unreachable peer is a warning; while sync is switched off a difference is shown as
// intended, never raised; a failed sync is AL-HA-16 with the recorded message, and none while sync is off.
func TestDiagnose_QHA12_Drift(t *testing.T) {
	f := newFixture(t, tunnels)
	find := func(fs []Finding, prefix string) []Finding {
		var out []Finding
		for _, x := range fs {
			if strings.HasPrefix(x.Check, prefix) {
				out = append(out, x)
			}
		}
		return out
	}
	env := func(peer func() (api.Shared, error)) Env {
		return Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerShared: peer}
	}
	if d := find(Diagnose(env(sharedOfFile(t, f.cfg, "", ""))), "ha.drift"); len(d) != 1 || d[0].Level != OK {
		t.Fatalf("equal sections: %+v", d)
	}
	d := find(Diagnose(env(sharedOfFile(t, f.cfg, "dns", "different: true\n"))), "ha.drift")
	if len(d) != 1 || d[0].Level != Defect || d[0].Alert != "AL-HA-15" || !strings.Contains(d[0].Check, "dns") || !strings.Contains(d[0].Text, "dmzctl ha sync off") {
		t.Fatalf("a differing section: %+v", d)
	}
	if d := find(Diagnose(env(func() (api.Shared, error) { return api.Shared{}, os.ErrNotExist })), "ha.drift"); len(d) != 1 || d[0].Level != Warn {
		t.Fatalf("an unreachable peer: %+v", d)
	}
	// sync switched off on purpose: the difference is intended
	if err := api.SetSyncHold(f.root, true, "A/B test", "joshua"); err != nil {
		t.Fatal(err)
	}
	fs := Diagnose(env(sharedOfFile(t, f.cfg, "dns", "different: true\n")))
	if d := find(fs, "ha.drift dns"); len(d) != 1 || d[0].Level != OK || !strings.Contains(d[0].Text, "intended") {
		t.Fatalf("an intended difference: %+v", d)
	}
	if s := find(fs, "ha.sync"); len(s) != 1 || s[0].Level != OK || !strings.Contains(s[0].Text, "A/B test") {
		t.Fatalf("the switch is not shown: %+v", s)
	}
	api.RecordSync(f.root, "push", os.ErrNotExist)
	if s := find(Diagnose(env(sharedOfFile(t, f.cfg, "", ""))), "ha.sync push"); len(s) != 0 {
		t.Fatalf("a failed sync raised while sync is off: %+v", s)
	}
	if err := api.SetSyncHold(f.root, false, "", ""); err != nil {
		t.Fatal(err)
	}
	s := find(Diagnose(env(sharedOfFile(t, f.cfg, "", ""))), "ha.sync push")
	if len(s) != 1 || s[0].Level != Defect || s[0].Alert != "AL-HA-16" || !strings.HasPrefix(s[0].Text, "This node could not") {
		t.Fatalf("a failed sync: %+v", s)
	}
}

// Q-DNS-6: running the doctor asks the names daemon to reconcile once; a failing call is not a finding.
func TestDiagnose_QDNS6_DoctorIsAReconcileTrigger(t *testing.T) {
	f := newFixture(t, tunnels)
	n := 0
	before := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame()})
	after := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), NamesReconcile: func() error { n++; return os.ErrNotExist }})
	if n != 1 {
		t.Fatalf("the reconcile was asked %d times", n)
	}
	if len(before) != len(after) {
		t.Fatalf("the reconcile changed the findings: %d vs %d", len(before), len(after))
	}
}

// R-SW-4 (shared-wan.md, guard classes): link_down means the HA link is broken while the peer is alive on another path; the finding must not say the peer is unreachable.
func TestCheckGuard_RSW4_LinkDownWordingSaysThePeerIsAlive(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "run/dmz/ha.guard"), []byte(`{"phase":"link_down","ready":false,"reason":"ha link down, peer alive on lan"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	f := checkGuard(root)
	if len(f) != 1 || f[0].Level != Defect || f[0].Alert != "AL-HA-2" {
		t.Fatalf("%+v", f)
	}
	for _, want := range []string{"peer is alive on another path", "link_down", "does not contest", "ha link down, peer alive on lan"} {
		if !strings.Contains(f[0].Text, want) {
			t.Errorf("missing %q in %q", want, f[0].Text)
		}
	}
	if strings.Contains(f[0].Text, "both paths") {
		t.Errorf("the old wording says both paths are down, which is not what link_down means: %q", f[0].Text)
	}
}

// R-SW-40 (Q-HA-9): doctor on a running pair finds a cloned machine-id (the same salted hash on both nodes) and, in the link-local mode, two HA interface names.
func TestDiagnose_RSW40_PairFacts(t *testing.T) {
	f := newFixture(t, tunnels)
	f.write(t, "/etc/machine-id", "0123456789abcdef0123456789abcdef\n", 0o444)
	m, err := status.LoadModel(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	mine := pairing.MachineIDHash("0123456789abcdef0123456789abcdef", pairing.Salt(m.Ha.Vrid))
	other := pairing.MachineIDHash("ffffffffffffffffffffffffffffffff", pairing.Salt(m.Ha.Vrid))
	run := func(peer pairing.PairFacts, err error) Finding {
		fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: zonesOfFile(t, f.cfg), PeerFacts: func() (pairing.PairFacts, error) { return peer, err }})
		for _, x := range fs {
			if strings.HasPrefix(x.Check, "ha.pair") {
				return x
			}
		}
		t.Fatalf("no ha.pair finding in %+v", fs)
		return Finding{}
	}
	if g := run(pairing.PairFacts{MachineIDHash: other, HAInterfaceName: m.Ha.Link.Name}, nil); g.Level != OK {
		t.Errorf("different machine-ids: %+v", g)
	}
	if g := run(pairing.PairFacts{MachineIDHash: mine}, nil); g.Level != Defect || g.Check != "ha.pair machine-id" || !strings.Contains(g.Text, "rm /etc/machine-id") {
		t.Errorf("a cloned machine-id: %+v", g)
	}
	if g := run(pairing.PairFacts{}, errors.New("connection refused")); g.Level != Warn || !strings.Contains(g.Text, "connection refused") {
		t.Errorf("an unreachable peer is a warning: %+v", g)
	}
	// the raw machine-id never leaves the node: the facts the API serves hold only the salted hash
	got, err := api.LocalPairFacts(f.root, f.cfg)
	if err != nil || got.MachineIDHash != mine || strings.Contains(got.MachineIDHash, "0123456789abcdef") {
		t.Errorf("local facts %+v %v", got, err)
	}
}

// TestDiagnose_RAPI11_UnsetSecretIsWarned: a referenced secret file with no value is a warning that names the key and the way in, and one that has a value is not;
// the doctor never prints a value.
func TestDiagnose_RAPI11_UnsetSecretIsWarned(t *testing.T) {
	f := newFixture(t, "")
	b, _ := os.ReadFile(f.cfg)
	if !strings.Contains(string(b), "/etc/dmz/ha/vrrp.secret") {
		t.Skip("the fixture has no HA secret")
	}
	if err := os.Remove(filepath.Join(f.root, "etc/dmz/ha/vrrp.secret")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	find := func() *Finding {
		fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg})
		for i := range fs {
			if fs[i].Check == "secrets.unset" && strings.Contains(fs[i].Text, "ha.auth_pass_file") {
				return &fs[i]
			}
		}
		return nil
	}
	got := find()
	if got == nil || got.Level != Warn || !strings.Contains(got.Text, "dmzctl secret set") || !strings.Contains(got.Text, "/v1/secrets/ha.auth_pass_file") {
		t.Fatalf("no warning for the unset secret: %+v", got)
	}
	if err := os.MkdirAll(filepath.Join(f.root, "etc/dmz/ha"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "etc/dmz/ha/vrrp.secret"), []byte("DOCTOR-MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := find(); got != nil {
		t.Errorf("a set secret is warned about: %+v", got)
	}
}

// R-CLI-61: gateway.yml edited after the last confirmed apply is a doctor warning; a touch is not; no record says never applied.
func TestDiagnose_RCLI61_ConfigChangedSinceApply(t *testing.T) {
	f := newFixture(t, tunnels)
	env := Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: zonesOfFile(t, f.cfg)}
	for _, x := range Diagnose(env) {
		if x.Check == "config.applied" {
			t.Fatalf("a freshly applied config warned: %+v", x)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(f.cfg, old, old)
	if err := applied.Write(f.cfg, filepath.Join(f.root, applied.File), old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = os.Chtimes(f.cfg, now, now) // touch only
	for _, x := range Diagnose(env) {
		if x.Check == "config.applied" {
			t.Fatalf("a touch warned: %+v", x)
		}
	}
	b, _ := os.ReadFile(f.cfg)
	_ = os.WriteFile(f.cfg, append(b, []byte("\n# edited\n")...), 0o644)
	got := find(t, Diagnose(env), "config.applied")
	if got.Level != Warn || !strings.Contains(got.Text, "dmzctl apply --check") {
		t.Errorf("edit not warned: %+v", got)
	}
	f.remove(t, applied.File)
	if got := find(t, Diagnose(env), "config.applied"); got.Level != Warn || !strings.Contains(got.Text, "never applied") {
		t.Errorf("never applied not said: %+v", got)
	}
}

// R-SW-29, R-HA-41: the guard's witness and link conditions are doctor findings with the alert ids the engine raises.
func TestCheckGuard_RHA41_RSW29_WitnessAndLinkFindings(t *testing.T) {
	cases := []struct {
		name, doc, alert, check string
		level                   Level
	}{
		{"witness unreachable on the standby", `{"phase":"ready","ready":true,"vrrp":"BACKUP","witness":{"state":"unreachable"}}`, "AL-WIT-2", "ha.witness", Defect},
		{"witness faulted", `{"phase":"ready","ready":true,"vrrp":"BACKUP","witness":{"state":"faulted","cause":"clock"}}`, "AL-WIT-1", "ha.witness", Warn},
		{"fenced", `{"phase":"fenced","ready":false,"reason":"witness and peer lost","vrrp":"BACKUP"}`, "AL-WIT-5", "ha.witness", Defect},
		{"gave the role up for a link", `{"phase":"yield","ready":false,"reason":"link failover: the wan link is down and the peer is fit"}`, "AL-HA-19", "ha.links", Warn},
		{"two links down", `{"phase":"ready","ready":true,"link_alarm":"two or more links are down (wan, ha): x"}`, "AL-HA-24", "ha.links", Defect},
	}
	for _, c := range cases {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "run/dmz/ha.guard"), []byte(c.doc), 0o644); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range checkGuard(root) {
			if f.Alert == c.alert && f.Check == c.check && f.Level == c.level {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s finding in %+v", c.name, c.alert, checkGuard(root))
		}
	}
}

// R-HA-58. TestCheckGuard_RHA58_PinFinding: with the guard's pin status the doctor says the failover's files are held (OK) or names what is not
// (AL-HA-33, the engine's own condition); without the status file it says nothing about pinning.
func TestCheckGuard_RHA58_PinFinding(t *testing.T) {
	for _, c := range []struct {
		name, pin, alert string
		lvl              Level
		has              bool
	}{
		{"none", "", "", OK, false},
		{"held", `{"files":36,"bytes":50000000}`, "", OK, true},
		{"missing", `{"files":35,"failed":[{"path":"birdc","error":"not found in /usr/sbin:/usr/bin:/sbin:/bin"}]}`, "AL-HA-33", Warn, true},
	} {
		root := t.TempDir()
		_ = os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "run/dmz/ha.guard"), []byte(`{"phase":"active","ready":true}`), 0o644)
		if c.pin != "" {
			_ = os.WriteFile(filepath.Join(root, "run/dmz/ha.pin"), []byte(c.pin), 0o644)
		}
		var got *Finding
		for _, f := range checkGuard(root) {
			if f.Check == "ha.pin" {
				got = &f
			}
		}
		if (got != nil) != c.has {
			t.Fatalf("%s: pin finding %+v", c.name, got)
		}
		if got != nil && (got.Level != c.lvl || got.Alert != c.alert) {
			t.Errorf("%s: %+v", c.name, *got)
		}
		if c.alert != "" && !strings.Contains(got.Text, "birdc") {
			t.Errorf("%s: the finding does not name the file: %q", c.name, got.Text)
		}
	}
}
