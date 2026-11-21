// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os/exec"
	"strings"
	"testing"
)

// R-WEB-30: the page's MAC helpers, run under node: the description of an interface, the one-MAC-one-device rule, the suggestion by order (a starting point, never
// more devices than interfaces), and the checks on what the admin typed.
func TestMacs_RWEB30_Helpers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		skipOrFail(t, "node is not installed")
	}
	script := `
const M = require('./assets/macs.js');
const out = [];
const nics = [{name:'ens20',mac:'bc:24:11:00:00:20',carrier:false},{name:'ens18',mac:'bc:24:11:00:00:18',carrier:true,ipv4:['10.0.0.2','10.0.0.3']},{name:'ens19',mac:'bc:24:11:00:00:19',carrier:true}];
out.push(M.describe(nics[1]));
out.push(M.describe(nics[0]));
out.push(JSON.stringify(M.suggest(['vtnet0','vtnet1','vtnet2','vtnet3'], nics)));
out.push(JSON.stringify(M.suggest([], nics)));
out.push(JSON.stringify(M.duplicates({a:'AA:bb:cc:dd:ee:01', b:'aa:bb:cc:dd:ee:01', c:'aa:bb:cc:dd:ee:02', d:''})));
out.push(JSON.stringify(M.problems({a:'aa:bb:cc:dd:ee:01', b:'nope', c:''})));
out.push(JSON.stringify(M.problems({a:'aa-bb-cc-dd-ee-01', b:'AA:BB:CC:DD:EE:01'})));
out.push(String(M.validMAC(' AA:BB:CC:DD:EE:FF ')) + String(M.validMAC('aa:bb:cc:dd:ee')) + String(M.validMAC('aa:bb:cc:dd:ee:gg')));
console.log(out.join('\n'));
`
	cmd := exec.Command(node, "-e", script)
	cmd.Dir = "."
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, b)
	}
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	want := []string{
		"ens18  bc:24:11:00:00:18  link up  10.0.0.2, 10.0.0.3",
		"ens20  bc:24:11:00:00:20  no link",
		`{"vtnet0":"bc:24:11:00:00:18","vtnet1":"bc:24:11:00:00:19","vtnet2":"bc:24:11:00:00:20"}`,
		`{}`,
		`["aa:bb:cc:dd:ee:01"]`,
		`["The MAC for b (nope) is not six hex pairs like aa:bb:cc:dd:ee:ff."]`,
		`["The MAC aa:bb:cc:dd:ee:01 is given to more than one device."]`,
		"truefalsefalse",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines: %q", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// R-WEB-35: an interface with an address in the network of the export's static address is suggested for it.
func TestMacs_RWEB35_SameNet(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		skipOrFail(t, "node is not installed")
	}
	script := `
const M = require('./assets/macs.js');
const nics = [{name:'ens18',ipv4:['10.20.0.9']},{name:'ens19',ipv4:['192.168.1.5']},{name:'ens20'}];
console.log(M.sameNet('10.20.0.2/24', nics).map(n=>n.name).join(',') + '|' + M.sameNet('10.30.0.2/24', nics).length + '|' + M.sameNet('dhcp', nics).length + '|' + M.sameNet('10.20.0.2/32', nics).length);
`
	cmd := exec.Command(node, "-e", script)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, b)
	}
	if got := strings.TrimSpace(string(b)); got != "ens18|0|0|0" {
		t.Errorf("sameNet = %q", got)
	}
}

// R-MIG-13 (Q-MIG-4, option C): the names the admin types in step 2 follow the validator's interface name rule, in the page as in the converter.
func TestNames_RMIG13_PageRule(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		skipOrFail(t, "node is not installed")
	}
	script := `
const M = require('./assets/macs.js');
console.log(JSON.stringify(M.nameProblems({a:'lan0', b:'uplink-1', c:''})));
console.log(M.nameProblems({a:'Lan0'}).length, M.nameProblems({a:'0lan'}).length, M.nameProblems({a:'lan'}).length, M.nameProblems({a:'abcdefghijklmnop'}).length, M.nameProblems({a:'not a name'}).length);
console.log(JSON.stringify(M.nameProblems({a:'dup', b:'dup'})));
`
	cmd := exec.Command(node, "-e", script)
	cmd.Dir = "."
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, b)
	}
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	if got[0] != "[]" || got[1] != "1 1 1 1 1" || !strings.Contains(got[2], "more than one device") {
		t.Errorf("got %q", got)
	}
}
