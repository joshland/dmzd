// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Loop protection, proven on real BIRD (R-RTG-12, R-RTG-13, R-RTG-14, R-BGP-14; Q-RTG-7 provisional): up to three BIRD instances in network namespaces made inside an
// unprivileged user namespace (no root, no rig). Every site runs a rendered /etc/bird/dmz-routing.conf (the renderer's output, not a hand-written filter) and announces
// one prefix of its own from a static protocol. The test reads what each site learned.

type meshNode struct {
	name   string // a, b, c
	asn    int
	prefix string // the prefix the site originates
	extra  string // more static routes (a fixture that announces bad prefixes)
}

type meshLink struct{ x, y string }

// nsMeshScript builds the namespaces and links, starts a BIRD per node, waits, and collects `show route all` and `show protocols` per node twice (the second
// sample proves the tables are stable: a loop grows or flaps).
func nsMeshScript(nodes []meshNode, links []meshLink) string {
	var b strings.Builder
	b.WriteString("set -e\nmount -t tmpfs none /run\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "ip netns add %s; ip -n %s link set lo up\n", n.name, n.name)
	}
	for i, l := range links {
		fmt.Fprintf(&b, "ip link add v%dx type veth peer name v%dy\n", i, i)
		fmt.Fprintf(&b, "ip link set v%dx netns %s; ip link set v%dy netns %s\n", i, l.x, i, l.y)
		fmt.Fprintf(&b, "ip -n %s addr add 10.9.%d.1/30 dev v%dx; ip -n %s link set v%dx up\n", l.x, i, i, l.x, i)
		fmt.Fprintf(&b, "ip -n %s addr add 10.9.%d.2/30 dev v%dy; ip -n %s link set v%dy up\n", l.y, i, i, l.y, i)
	}
	for _, n := range nodes {
		fmt.Fprintf(&b, "ip netns exec %s bird -f -c %s.conf -s %s.ctl >%s.log 2>&1 &\n", n.name, n.name, n.name, n.name)
	}
	b.WriteString("sleep 12\n")
	for round := 1; round <= 2; round++ {
		for _, n := range nodes {
			fmt.Fprintf(&b, "birdc -s %s.ctl show route all table master4 >%s.routes%d 2>&1 || true\n", n.name, n.name, round)
			fmt.Fprintf(&b, "birdc -s %s.ctl show protocols all >%s.protocols%d 2>&1 || true\n", n.name, n.name, round)
		}
		if round == 1 {
			b.WriteString("sleep 4\n")
		}
	}
	b.WriteString("kill $(jobs -p) 2>/dev/null || true\nwait 2>/dev/null || true\n")
	return b.String()
}

// neighborIP is the address of node other on its link to node n.
func meshAddr(links []meshLink, from, to string) string {
	for i, l := range links {
		if l.x == from && l.y == to {
			return fmt.Sprintf("10.9.%d.2", i)
		}
		if l.y == from && l.x == to {
			return fmt.Sprintf("10.9.%d.1", i)
		}
	}
	return ""
}

func skipUnlessNetns(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("functional test: skipped with -short")
	}
	for _, bin := range []string{"bird", "birdc", "ip", "unshare", "mount", "timeout"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if err := exec.Command("unshare", "-Urmn", "true").Run(); err != nil {
		t.Skip("unprivileged user and network namespaces are not available")
	}
}

// runMesh renders each site's routing file, runs the namespaces, and returns the files of the run by name (a.routes1, a.protocols2, ...).
func runMesh(t *testing.T, nodes []meshNode, links []meshLink, neighbors map[string][]string, exportDoc map[string]string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range nodes {
		var nb []string
		for _, peer := range nodes {
			if peer.name == n.name {
				continue
			}
			if ip := meshAddr(links, n.name, peer.name); ip != "" {
				if lines, ok := neighbors[n.name+">"+peer.name]; ok {
					nb = append(nb, fmt.Sprintf("      - {name: %s, address: %s, asn: %d, connect_only: true, %s}", peer.name, ip, peer.asn, strings.Join(lines, ", ")))
				} else {
					nb = append(nb, fmt.Sprintf("      - {name: %s, address: %s, asn: %d, connect_only: true, redistribute: [static]}", peer.name, ip, peer.asn))
				}
			}
		}
		doc := "\nschema_version: 2\nrouting:\n  router_id: 10.10.0." + fmt.Sprint(len(n.name)+int(n.name[0]-'a')+1) + "\n  bgp:\n    enabled: true\n    asn: " + fmt.Sprint(n.asn) +
			"\n    neighbors:\n" + strings.Join(nb, "\n") + "\n" + exportDoc[n.name]
		write(n.name+"-routing.conf", bgpFile(t, doc))
		write(n.name+".conf", fmt.Sprintf(`router id 10.10.0.%d;
log stderr all;
protocol device {}
protocol static origin { ipv4; route %s blackhole; %s }
include "%s";
`, int(n.name[0]-'a')+11, n.prefix, n.extra, filepath.Join(dir, n.name+"-routing.conf")))
	}
	write("run.sh", nsMeshScript(nodes, links))
	cmd := exec.Command("timeout", "90", "unshare", "-Urmn", "bash", "run.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace run: %v\n%s", err, out)
	}
	files := map[string]string{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
			files[e.Name()] = string(b)
		}
	}
	return files
}

// established reports that the protocol of node n towards peer is Established in the protocols dump.
func established(files map[string]string, n, peer string) bool {
	d := files[n+".protocols2"]
	i := strings.Index(d, "dmzbgp_"+peer+" ")
	return i >= 0 && strings.Contains(d[i:min(len(d), i+200)], "Established")
}

// routeBlock is the `show route all` block of one prefix on a node (up to the next prefix), "" when absent.
func routeBlock(files map[string]string, node, prefix string, round int) string {
	d := files[fmt.Sprintf("%s.routes%d", node, round)]
	i := strings.Index(d, "\n"+prefix+" ")
	if i < 0 && strings.HasPrefix(d, prefix+" ") {
		i = -1
	} else if i < 0 {
		return ""
	}
	rest := d[i+1:]
	// the next route line starts at column 0 with a digit
	lines := strings.Split(rest, "\n")
	out := []string{lines[0]}
	for _, l := range lines[1:] {
		if l != "" && l[0] >= '0' && l[0] <= '9' {
			break
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// asPath returns the BGP.as_path values of a route block, one string per path.
func asPaths(block string) []string {
	var out []string
	for _, l := range strings.Split(block, "\n") {
		if i := strings.Index(l, "bgp_path:"); i >= 0 {
			out = append(out, strings.TrimSpace(l[i+len("bgp_path:"):]))
		}
	}
	return out
}

func meshDump(files map[string]string) string {
	var b strings.Builder
	for _, n := range []string{"a", "b", "c"} {
		for _, k := range []string{".routes2", ".protocols2", ".log"} {
			if v, ok := files[n+k]; ok {
				b.WriteString("--- " + n + k + "\n" + v)
			}
		}
	}
	return b.String()
}

var (
	meshA = meshNode{name: "a", asn: 65001, prefix: "10.101.0.0/24"}
	meshB = meshNode{name: "b", asn: 65002, prefix: "10.102.0.0/24"}
	meshC = meshNode{name: "c", asn: 65003, prefix: "10.103.0.0/24"}
)

// R-RTG-14, R-BGP-14: a three-site FULL mesh with the defaults (redistribute: [static]) does not loop: every site learns the other two prefixes straight from their
// origin with a path of one AS, no site holds a path through a third site, none learns its own prefix back, and the tables are the same a few seconds later.
func TestBGPMesh_RRTG14_ThreeSiteMeshDoesNotLoop(t *testing.T) {
	skipUnlessNetns(t)
	nodes := []meshNode{meshA, meshB, meshC}
	links := []meshLink{{"a", "b"}, {"b", "c"}, {"a", "c"}}
	files := runMesh(t, nodes, links, nil, nil)
	for _, n := range nodes {
		for _, p := range nodes {
			if n.name != p.name && !established(files, n.name, p.name) {
				t.Fatalf("session %s to %s is not Established\n%s", n.name, p.name, meshDump(files))
			}
		}
		for _, o := range nodes {
			blk := routeBlock(files, n.name, o.prefix, 2)
			if o.name == n.name {
				if strings.Contains(blk, "bgp_path") {
					t.Errorf("site %s learned its own prefix %s back through BGP\n%s", n.name, o.prefix, meshDump(files))
				}
				continue
			}
			paths := asPaths(blk)
			if len(paths) != 1 || paths[0] != fmt.Sprint(o.asn) {
				t.Errorf("site %s: %s has paths %q, want exactly [%d] (a path through a third site is a loop)\n%s", n.name, o.prefix, paths, o.asn, meshDump(files))
			}
		}
		if c1, c2 := files[n.name+".routes1"], files[n.name+".routes2"]; len(strings.Split(c1, "\n")) != len(strings.Split(c2, "\n")) {
			t.Errorf("site %s: the table changed between two samples\n%s", n.name, meshDump(files))
		}
	}
}

// R-RTG-14: a chain a - b - c with the defaults gives no transit: b learns both ends, a does not learn c's prefix through b (no re-export unless declared).
func TestBGPMesh_RRTG14_ChainHasNoTransitByDefault(t *testing.T) {
	skipUnlessNetns(t)
	nodes := []meshNode{meshA, meshB, meshC}
	links := []meshLink{{"a", "b"}, {"b", "c"}}
	files := runMesh(t, nodes, links, nil, nil)
	if !established(files, "a", "b") || !established(files, "b", "c") {
		t.Fatalf("a session is not Established\n%s", meshDump(files))
	}
	if routeBlock(files, "b", meshA.prefix, 2) == "" || routeBlock(files, "b", meshC.prefix, 2) == "" {
		t.Errorf("b must learn both ends\n%s", meshDump(files))
	}
	for _, c := range []struct{ node, prefix string }{{"a", meshC.prefix}, {"c", meshA.prefix}} {
		if blk := routeBlock(files, c.node, c.prefix, 2); blk != "" {
			t.Errorf("%s learned %s through b although b declares no re-export\n%s", c.node, c.prefix, meshDump(files))
		}
	}
}

// R-RTG-14: the same chain where b DECLARES the re-export (an export filter that accepts source bgp and the static origin): a learns c's prefix with the path b c, and
// the declared re-export in a triangle does not loop either (BIRD refuses a path that holds its own AS; no site holds a path longer than the shortest, no own prefix back).
func TestBGPMesh_RRTG14_DeclaredReexport(t *testing.T) {
	skipUnlessNetns(t)
	nodes := []meshNode{meshA, meshB, meshC}
	reexport := "  filters:\n    - name: all-bgp\n      rules:\n        - {source: bgp, action: accept}\n        - {source: static, action: accept}\n"
	decl := func(from string, tos ...string) map[string][]string {
		m := map[string][]string{}
		for _, to := range tos {
			m[from+">"+to] = []string{"export: all-bgp"}
		}
		return m
	}
	t.Run("chain", func(t *testing.T) {
		links := []meshLink{{"a", "b"}, {"b", "c"}}
		files := runMesh(t, nodes, links, decl("b", "a", "c"), map[string]string{"b": reexport})
		paths := asPaths(routeBlock(files, "a", meshC.prefix, 2))
		if len(paths) != 1 || paths[0] != "65002 65003" {
			t.Errorf("a: paths of %s = %q, want [65002 65003]\n%s", meshC.prefix, paths, meshDump(files))
		}
	})
	t.Run("triangle", func(t *testing.T) {
		links := []meshLink{{"a", "b"}, {"b", "c"}, {"a", "c"}}
		nb := map[string][]string{}
		ex := map[string]string{}
		for _, n := range nodes {
			ex[n.name] = reexport
			for _, o := range nodes {
				if o.name != n.name {
					nb[n.name+">"+o.name] = []string{"export: all-bgp"}
				}
			}
		}
		files := runMesh(t, nodes, links, nb, ex)
		for _, n := range nodes {
			for _, o := range nodes {
				blk := routeBlock(files, n.name, o.prefix, 2)
				if o.name == n.name {
					if strings.Contains(blk, "bgp_path") {
						t.Errorf("site %s learned its own prefix back\n%s", n.name, meshDump(files))
					}
					continue
				}
				for _, p := range asPaths(blk) {
					if strings.Count(" "+p+" ", fmt.Sprintf(" %d ", n.asn)) != 0 {
						t.Errorf("site %s holds a path that contains its own AS: %s\n%s", n.name, p, meshDump(files))
					}
					if len(strings.Fields(p)) > 2 {
						t.Errorf("site %s holds a path longer than 2 hops (a loop): %s\n%s", n.name, p, meshDump(files))
					}
				}
			}
			if c1, c2 := files[n.name+".routes1"], files[n.name+".routes2"]; len(strings.Split(c1, "\n")) != len(strings.Split(c2, "\n")) {
				t.Errorf("site %s: the table changed between two samples\n%s", n.name, meshDump(files))
			}
		}
	})
}

// R-RTG-12, R-RTG-13: a neighbor that announces the default route, martians, a network of this box and a prefix longer than one of this box's, besides one good prefix:
// only the good prefix is imported. With allow_default the default route is imported too and nothing else changes.
func TestBGPGuard_RRTG12_ImportGuardsInNetns(t *testing.T) {
	skipUnlessNetns(t)
	bad := "route 0.0.0.0/0 blackhole; route 127.9.0.0/16 blackhole; route 169.254.7.0/24 blackhole; route 10.10.0.0/24 blackhole; route 10.10.0.128/25 blackhole; route 224.1.0.0/16 blackhole;"
	nodes := []meshNode{meshA, {name: "b", asn: 65002, prefix: "10.102.0.0/24", extra: bad}}
	links := []meshLink{{"a", "b"}}
	for _, tc := range []struct {
		name         string
		neighbor     []string
		wantDefault  bool
		wantAccepted []string
	}{
		{"default import", []string{"redistribute: [static]"}, false, []string{"10.102.0.0/24"}},
		{"allow_default", []string{"redistribute: [static]", "allow_default: true"}, true, []string{"10.102.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := runMesh(t, nodes, links, map[string][]string{"a>b": tc.neighbor}, nil)
			if !established(files, "a", "b") {
				t.Fatalf("the session is not Established\n%s", meshDump(files))
			}
			r := files["a.routes2"]
			for _, ok := range tc.wantAccepted {
				if !strings.Contains(r, ok+" ") {
					t.Errorf("a did not import %s\n%s", ok, meshDump(files))
				}
			}
			for _, refused := range []string{"127.9.0.0/16", "169.254.7.0/24", "10.10.0.0/24", "10.10.0.128/25", "224.1.0.0/16"} {
				if strings.Contains(r, "\n"+refused+" ") || strings.HasPrefix(r, refused+" ") {
					t.Errorf("a imported %s although a guard refuses it\n%s", refused, meshDump(files))
				}
			}
			if got := routeBlock(files, "a", "0.0.0.0/0", 2) != ""; got != tc.wantDefault {
				t.Errorf("default route imported = %v, want %v\n%s", got, tc.wantDefault, meshDump(files))
			}
		})
	}
}

// R-RTG-13: past max_prefixes the session is restarted and the limit is logged, instead of the table filling; under the limit it stays up.
func TestBGPGuard_RRTG13_LimitRestartsTheSession(t *testing.T) {
	skipUnlessNetns(t)
	var routes []string
	for i := 0; i < 8; i++ {
		routes = append(routes, fmt.Sprintf("route 10.150.%d.0/24 blackhole;", i))
	}
	nodes := []meshNode{meshA, {name: "b", asn: 65002, prefix: "10.102.0.0/24", extra: strings.Join(routes, " ")}}
	links := []meshLink{{"a", "b"}}
	over := runMesh(t, nodes, links, map[string][]string{"a>b": {"redistribute: [static]", "max_prefixes: 3"}}, nil)
	if !strings.Contains(strings.ToLower(over["a.log"]), "limit") {
		t.Errorf("no limit message in the log of a limit of 3 against 9 prefixes\n%s", meshDump(over))
	}
	if n := strings.Count(over["a.routes2"], "10.150."); n > 3 {
		t.Errorf("%d of the 8 prefixes are in the table past a limit of 3\n%s", n, meshDump(over))
	}
	under := runMesh(t, nodes, links, map[string][]string{"a>b": {"redistribute: [static]", "max_prefixes: 50"}}, nil)
	if !established(under, "a", "b") || strings.Contains(strings.ToLower(under["a.log"]), "limit") {
		t.Errorf("a limit of 50 against 9 prefixes must leave the session up\n%s", meshDump(under))
	}
}

// R-RTG-16: a neighbor with `accept: [10.20.0.0/16]` imports a route inside it and refuses one outside it, even though no guard would refuse either; and a neighbor with no
// accept (Q-RTG-7: permissive) imports both. Real BIRD, two namespaces, the filter the renderer wrote.
func TestBGPPolicy_RRTG16_AcceptInNetns(t *testing.T) {
	skipUnlessNetns(t)
	extra := "route 10.20.5.0/24 blackhole; route 10.30.5.0/24 blackhole;"
	nodes := []meshNode{meshA, {name: "b", asn: 65002, prefix: "10.102.0.0/24", extra: extra}}
	links := []meshLink{{"a", "b"}}
	for _, tc := range []struct {
		name     string
		neighbor []string
		imported []string
		refused  []string
	}{
		{"accept narrows", []string{"redistribute: [static]", "accept: [10.20.0.0/16]"}, []string{"10.20.5.0/24"}, []string{"10.30.5.0/24", "10.102.0.0/24"}},
		{"no accept is permissive", []string{"redistribute: [static]"}, []string{"10.20.5.0/24", "10.30.5.0/24", "10.102.0.0/24"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := runMesh(t, nodes, links, map[string][]string{"a>b": tc.neighbor}, nil)
			if !established(files, "a", "b") {
				t.Fatalf("the session is not Established\n%s", meshDump(files))
			}
			r := files["a.routes2"]
			for _, p := range tc.imported {
				if !strings.Contains(r, p+" ") {
					t.Errorf("a did not import %s\n%s", p, meshDump(files))
				}
			}
			for _, p := range tc.refused {
				if strings.Contains(r, "\n"+p+" ") || strings.HasPrefix(r, p+" ") {
					t.Errorf("a imported %s although accept does not name it\n%s", p, meshDump(files))
				}
			}
		})
	}
}
