// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"os/exec"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func leasedModel(t *testing.T, v2 bool, edit func(string) string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-dns.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if edit != nil {
		s = edit(s)
	}
	if v2 {
		s = "schema_version: 2\n" + s
	}
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const leasedWant = `{
  "version": 1,
  "ha": false,
  "zones": [
    {
      "zone": "office",
      "domain": "office.example.net",
      "register": true,
      "networks": [
        "10.20.0.0/24"
      ]
    }
  ],
  "fixed": [
    "fw-a.office.example.net.",
    "intranet.example.net.",
    "nas.office.example.net.",
    "printer.office.example.net."
  ]
}
`

// TestLeased_RDNSN7: leased.json, the Kea run_script entry, the hook script and the unit exist for a v2 document with register_leases, and for nothing else.
func TestLeased_RDNSN7(t *testing.T) {
	p := Render(leasedModel(t, true, nil))
	f := p.File(paths.LeasedJSON)
	if f == nil {
		t.Fatal("no leased.json in the plan")
	}
	got := f.Content
	if d := rtgFirstDiff(got, leasedWant); d != "" {
		t.Fatal(d)
	}
	kea := p.File("/etc/kea/kea-dhcp4.conf")
	if kea == nil || !strings.Contains(kea.Content, `"libdhcp_run_script.so"`) || !strings.Contains(kea.Content, paths.KeaHookBinary) ||
		!strings.Contains(kea.Content, `"sync": false`) {
		t.Fatalf("no run_script hook in the Kea config:\n%v", kea)
	}
	if u := p.File(leasedUnit); u == nil || !strings.Contains(u.Content, "ExecStart=/usr/bin/dmzd dns-names") {
		t.Fatalf("unit: %+v", u)
	}
}

// TestHook_RDNSN13_KeaRunsTheBinaryDirectly: the run_script entry names the installed Zig binary and nothing is rendered between Kea and it: no shell wrapper, no
// file at the old script path, no fallback to the Go child. The binary belongs to the package, so the plan neither renders nor owns it (Q-DNS-10, owner 2026-11-14:
// "we should directly invoke the zig binary, and should have no multi-part fallback").
func TestHook_RDNSN13_KeaRunsTheBinaryDirectly(t *testing.T) {
	if paths.KeaHookBinary != "/usr/share/kea/scripts/kea-leaselink" {
		t.Fatalf("hook binary path %q", paths.KeaHookBinary)
	}
	p := Render(leasedModel(t, true, nil))
	kea := p.File("/etc/kea/kea-dhcp4.conf")
	if kea == nil || !strings.Contains(kea.Content, `"name": "/usr/share/kea/scripts/kea-leaselink"`) || !strings.Contains(kea.Content, `"sync": false`) {
		t.Fatalf("run_script does not name the binary:\n%v", kea)
	}
	for _, path := range []string{"/usr/share/kea/scripts/kea-leaselink", paths.KeaHookBinary} {
		if p.File(path) != nil {
			t.Errorf("%s is rendered: nothing may stand between Kea and the binary", path)
		}
	}
	for _, f := range p.Files {
		if strings.Contains(f.Content, "dns-hook") {
			t.Errorf("%s mentions the Go child: no runtime fallback", f.Path)
		}
	}
	for _, o := range p.OwnedGlobs {
		if strings.Contains(o, "kea-leaselink") {
			t.Errorf("the plan owns %s", o)
		}
	}
}

func TestLeased_GatedByV2AndRegister(t *testing.T) {
	cases := []struct {
		name string
		v2   bool
		edit func(string) string
	}{
		{"v1 with register_leases renders nothing new", false, nil},
		{"v2 without register_leases", true, func(s string) string { return strings.Replace(s, ", register_leases: true", "", 1) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Render(leasedModel(t, c.v2, c.edit))
			for _, path := range []string{paths.LeasedJSON, paths.KeaHookBinary, leasedUnit} {
				if p.File(path) != nil {
					t.Errorf("%s is rendered", path)
				}
			}
			if kea := p.File("/etc/kea/kea-dhcp4.conf"); kea != nil && strings.Contains(kea.Content, "run_script") {
				t.Error("the Kea config has the run_script hook")
			}
		})
	}
}

func exampleKea(t *testing.T, path string) string {
	t.Helper()
	b, err := testutil.ReadExample(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("%s: %v", path, errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	f := Render(m).File("/etc/kea/kea-dhcp4.conf")
	if f == nil {
		t.Fatal("no kea config")
	}
	return f.Content
}

// TestAdvertisePeer_RDNSN6: option 6 is the VIP, then both real LAN addresses in address order: the same list on both nodes (shared-ha too).
func TestAdvertisePeer_RDNSN6(t *testing.T) {
	const want = `"data": "10.20.0.1, 10.20.0.2, 10.20.0.3"`
	for _, f := range []string{"vip-ha/node-a.yml", "vip-ha/node-b.yml", "shared-ha/node-a.yml", "shared-ha/node-b.yml"} {
		t.Run(f, func(t *testing.T) {
			if got := exampleKea(t, "../../examples/"+f); !strings.Contains(got, want) {
				t.Errorf("option 6 of %s is not %s:\n%s", f, want, got)
			}
		})
	}
	// off: the VIP only
	b, _ := testutil.ReadExample("../../examples/vip-ha/node-a.yml")
	off := strings.Replace(string(b), ", advertise_peer: true", "", 1)
	doc, _ := config.Parse([]byte(off))
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got := Render(m).File("/etc/kea/kea-dhcp4.conf").Content; !strings.Contains(got, `"data": "10.20.0.1"`) || strings.Contains(got, "10.20.0.3") {
		t.Errorf("default is not the VIP only:\n%s", got)
	}
}

// TestLeased_QDNS6_UnitIsSmallAndLowPriority: the names daemon's unit carries the owner's limits (Q-DNS-6): low priority, a memory ceiling, a Go memory limit.
func TestLeased_QDNS6_UnitIsSmallAndLowPriority(t *testing.T) {
	for _, want := range []string{"Nice=10", "CPUWeight=20", "IOWeight=10", "MemoryHigh=24M", "MemoryMax=48M", "Environment=GOMEMLIMIT=20MiB GOGC=50"} {
		if !strings.Contains(leasedUnitText(&model.Model{}), want) {
			t.Errorf("dmz-dnsnames.service lacks %q", want)
		}
	}
}

// TestLeased_QDNS6_DnsdistTakesLivePushes: with lease names registered (v2) dnsdist.conf has the live-push functions and reads no names file; a document
// without them renders the formula's file unchanged (parity).
func TestLeased_QDNS6_DnsdistTakesLivePushes(t *testing.T) {
	live := dnsdistConfText(leasedModel(t, true, nil))
	for _, want := range []string{"function dmzLeasesBegin()", "function dmzLeasesCommit()", "local dmzReloadBase = dmzReload", `dofile", "/dev/null"`} {
		if want == `dofile", "/dev/null"` {
			want = `pcall(dofile, "/dev/null")`
		}
		if !strings.Contains(live, want) {
			t.Errorf("the live dnsdist.conf lacks %q", want)
		}
	}
	if strings.Contains(live, "%%") || strings.Contains(live, "%(") {
		t.Error("an unreplaced placeholder is left in the live dnsdist.conf")
	}
	plain := dnsdistConfText(leasedModel(t, false, nil))
	if strings.Contains(plain, "dmzLeasesCommit") || !strings.Contains(plain, dnsdistLeases) {
		t.Error("a document without lease names changed (parity)")
	}
}

// TestLeased_QDNS6_LiveLuaBehaviour runs the pushed-names Lua against stubs of dnsdist's API: a push adds names and PTR entries, a second push removes
// what is gone, a static name is never overwritten, a name outside a registering domain is ignored, and dmzReload keeps the pushed names.
func TestLeased_QDNS6_LiveLuaBehaviour(t *testing.T) {
	lua, err := exec.LookPath("lua")
	if err != nil {
		t.Skip("no lua interpreter")
	}
	live := strings.ReplaceAll(dnsdistLiveLua, "%%", "%")
	script := `
local function newDNSName(n) return n end
local function reverse4(a) local p = {} for o in a:gmatch("%d+") do table.insert(p, 1, o) end return table.concat(p, ".") .. ".in-addr.arpa." end
dmz = {st = {hosts = {["static.iso1.test."] = {a = {"192.0.2.9"}, aaaa = {}, only = {}, only_set = {}}}, ptr = {},
             ldom = {check = function(self, n) return n:sub(-10) == ".iso1.test" or n:sub(-11) == ".iso1.test." end}, lnames = {}}, servers = {}}
function dmzReload()  -- the base: a fresh table in force, as the real one builds it
  dmz.st = {hosts = {["static.iso1.test."] = {a = {"192.0.2.9"}, aaaa = {}, only = {}, only_set = {}}}, ptr = {},
            ldom = dmz.st.ldom, lnames = {}}
  return "reloaded: base"
end
` + live + `
local function count(t) local n = 0 for _ in pairs(t) do n = n + 1 end return n end
dmzLeasesBegin()
dmzLeasesAdd({["a.iso1.test."] = {a = {"192.168.17.5"}}, ["static.iso1.test."] = {a = {"192.168.17.6"}}, ["x.other.test."] = {a = {"10.0.0.1"}}})
local rc = dmzLeasesCommit()
assert(rc == "reloaded: 3 entries live, 1 lease names, 2 ignored", rc)
assert(dmz.st.hosts["a.iso1.test."].a[1] == "192.168.17.5")
assert(dmz.st.hosts["static.iso1.test."].a[1] == "192.0.2.9", "a static name was overwritten")
assert(dmz.st.ptr["5.17.168.192.in-addr.arpa."] == "a.iso1.test.")
assert(dmz.st.hosts["x.other.test."] == nil)
assert(dmzReload() == "reloaded: base")
assert(dmz.st.hosts["a.iso1.test."], "an apply dropped the pushed names")
dmzLeasesBegin()
dmzLeasesAdd({["b.iso1.test."] = {a = {"192.168.17.7"}}})
dmzLeasesCommit()
assert(dmz.st.hosts["a.iso1.test."] == nil and dmz.st.ptr["5.17.168.192.in-addr.arpa."] == nil, "a gone name stays")
assert(dmz.st.hosts["b.iso1.test."] and count(dmz.st.lnames) == 1)

-- the delta: add, change the address of one, remove one; only those names are touched
rc = dmzLeasesPatch({["c.iso1.test."] = {a = {"192.168.17.8"}}, ["b.iso1.test."] = {a = {"192.168.17.9"}}}, {})
assert(rc == "patched: 2 entries live, 2 lease names", rc)
assert(dmz.st.hosts["b.iso1.test."].a[1] == "192.168.17.9" and dmz.st.ptr["7.17.168.192.in-addr.arpa."] == nil, "a changed address leaves its old PTR")
assert(dmz.st.ptr["9.17.168.192.in-addr.arpa."] == "b.iso1.test." and dmz.st.ptr["8.17.168.192.in-addr.arpa."] == "c.iso1.test.")
rc = dmzLeasesPatch({}, {"b.iso1.test."})
assert(rc == "patched: 1 entries live, 1 lease names", rc)
assert(dmz.st.hosts["b.iso1.test."] == nil and dmz.st.ptr["9.17.168.192.in-addr.arpa."] == nil and dmz.st.hosts["c.iso1.test."])
-- a static name stays untouched by a delta, an unknown name in dels is harmless, a name outside a registering domain is counted live but not served
rc = dmzLeasesPatch({["static.iso1.test."] = {a = {"1.2.3.4"}}, ["y.other.test."] = {a = {"10.0.0.2"}}}, {"nobody.iso1.test."})
assert(rc == "patched: 3 entries live, 1 lease names", rc)
assert(dmz.st.hosts["static.iso1.test."].a[1] == "192.0.2.9" and dmz.st.hosts["y.other.test."] == nil)
-- an apply keeps what the deltas built
assert(dmzReload() == "reloaded: base")
assert(dmz.st.hosts["c.iso1.test."] and dmz.st.ptr["8.17.168.192.in-addr.arpa."] == "c.iso1.test.")
-- without a full table first a delta refuses
dmz.live = nil
assert(dmzLeasesPatch({}, {}):sub(1, 5) == "error")
print("ok")
`
	out, err := exec.Command(lua, "-e", script).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("lua: %v\n%s", err, out)
	}
}

// TestLeased_QDNS6_DnsdistKickDropin: dnsdist's start runs `dmzd dns-kick` (so a restart after a crash pushes the names again); the drop-in exists only with lease names registered.
func TestLeased_QDNS6_DnsdistKickDropin(t *testing.T) {
	if !strings.Contains(leasedDnsdistDropinText, "ExecStartPost=-/usr/bin/dmzd dns-kick") {
		t.Fatalf("drop-in:\n%s", leasedDnsdistDropinText)
	}
}
