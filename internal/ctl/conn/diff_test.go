// SPDX-License-Identifier: GPL-2.0-only

package conn

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const diffScript = `
import sys, json
sys.path.insert(0, sys.argv[1])
from dmz.ctl import conn
lines = json.load(sys.stdin)
out = []
for l in lines:
    e = conn.parse_conntrack(l)
    d = conn.parse_drop(l)
    out.append({"ct": None if e is None else {k: e[k] for k in ("event","proto","protonum","ttl","state","src","dst","sport","dport","rsrc","rdst","rsport","rdport","flags","obytes","rbytes","age")},
                "drop": None if d is None else {"ts": d["ts"], "flags": d["flags"], "SRC": d["SRC"], "SPT": d.get("SPT"), "DPT": d.get("DPT")}})
print(json.dumps(out))
`

// TestParse_DifferentialPython compares the parsers (R-CLI-7, R-CLI-8) with the formula's Python on the fixtures and some odd lines.
func TestParse_DifferentialPython(t *testing.T) {
	formula, _ := filepath.Abs("../../../../dmz-formula")
	if _, err := os.Stat(filepath.Join(formula, "dmz/ctl/conn.py")); err != nil {
		t.Skip("formula repository not available")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	lines := append(strings.Split(ctList, "\n"), ctEvent, ctExtended, drop1, drop2, "", "garbage", "[UPDATE] tcp 6 src=1.1.1.1 dst=2.2.2.2 sport=1 dport=2 src=2.2.2.2 dst=1.1.1.1 sport=2 dport=1 src=3.3.3.3",
		"ipv6     10 tcp      6 10 TIME_WAIT src=::1 dst=::2 sport=1 dport=2 src=::2 dst=::1 sport=2 dport=1 [ASSURED] delta-time=x",
		"x dmz-drop: SRC=1.2.3.4 SPT=abc DPT=80 SYN FIN", "2026-01-02T03:04:05 dmz-drop: SRC= DST=1")
	in, _ := json.Marshal(lines)
	cmd := exec.Command("python3", "-I", "-c", diffScript, formula)
	cmd.Stdin = strings.NewReader(string(in))
	b, err := cmd.Output()
	if err != nil {
		t.Skipf("python reference unusable: %v", err)
	}
	var want []struct {
		CT   map[string]any `json:"ct"`
		Drop map[string]any `json:"drop"`
	}
	if err := json.Unmarshal(b, &want); err != nil || len(want) != len(lines) {
		t.Fatalf("bad reference output: %v", err)
	}
	opt := func(p *int) any {
		if p == nil {
			return nil
		}
		return float64(*p)
	}
	str := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	for i, l := range lines {
		e := ParseConntrack(l)
		w := want[i].CT
		if (e == nil) != (w == nil) {
			t.Errorf("%q: nil mismatch (go %v, python %v)", l, e, w)
			continue
		}
		if e != nil {
			flags := []any{}
			for _, f := range e.Flags {
				flags = append(flags, f)
			}
			got := map[string]any{"event": str(e.Event), "proto": e.Proto, "protonum": float64(e.Protonum), "ttl": opt(e.TTL), "state": str(e.State), "src": e.Src, "dst": str(e.Dst),
				"sport": opt(e.Sport), "dport": opt(e.Dport), "rsrc": str(e.RSrc), "rdst": str(e.RDst), "rsport": opt(e.RSport), "rdport": opt(e.RDport), "flags": flags,
				"obytes": opt(e.OBytes), "rbytes": opt(e.RBytes), "age": opt(e.Age)}
			if fmt.Sprint(got) != fmt.Sprint(w) {
				t.Errorf("%q:\n go     %v\n python %v", l, got, w)
			}
		}
		d := ParseDrop(l)
		wd := want[i].Drop
		if (d == nil) != (wd == nil) {
			t.Errorf("%q: drop nil mismatch", l)
			continue
		}
		if d != nil {
			spt := any(nil)
			if v, ok := d.KV["SPT"]; ok {
				spt = v
				if n, ok := d.Int("SPT"); ok {
					spt = float64(n)
				}
			}
			dpt := any(nil)
			if v, ok := d.KV["DPT"]; ok {
				dpt = v
				if n, ok := d.Int("DPT"); ok {
					dpt = float64(n)
				}
			}
			flags := []any{}
			for _, f := range d.Flags {
				flags = append(flags, f)
			}
			got := map[string]any{"ts": str(d.TS), "flags": flags, "SRC": d.KV["SRC"], "SPT": spt, "DPT": dpt}
			if fmt.Sprint(got) != fmt.Sprint(wd) {
				t.Errorf("%q:\n go     %v\n python %v", l, got, wd)
			}
		}
	}
}
