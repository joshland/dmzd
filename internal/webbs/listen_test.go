// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// TestChoose_ListenMenu_RWEB14: the menu offers loopback first, all interfaces and each interface address, and an empty answer
// takes loopback, which is the only choice that is not a network one.
func TestChoose_ListenMenu_RWEB14(t *testing.T) {
	nics := []NIC{{Name: "wan0", MAC: "aa:bb:cc:dd:ee:01", Carrier: true}, {Name: "lan0", MAC: "aa:bb:cc:dd:ee:02"}}
	addrs := func(name string) []string {
		if name == "lan0" {
			return []string{"10.10.0.1"}
		}
		return []string{"203.0.113.2"}
	}
	choices := ListChoices("8444", nics, addrs)
	if len(choices) != 4 || choices[0].Addr != "127.0.0.1:8444" || choices[0].Network {
		t.Fatalf("menu: %+v", choices)
	}
	if choices[1].Addr != "0.0.0.0:8444" || !choices[1].Network {
		t.Fatalf("all interfaces: %+v", choices[1])
	}
	if !strings.Contains(choices[2].Label, "link up") || !strings.Contains(choices[3].Label, "no link") {
		t.Fatalf("link presence missing from the labels: %q / %q", choices[2].Label, choices[3].Label)
	}
	var out bytes.Buffer
	c, err := Choose(bufio.NewReader(strings.NewReader("\n")), &out, choices)
	if err != nil || c.Addr != "127.0.0.1:8444" {
		t.Fatalf("empty answer: %+v %v", c, err)
	}
	c, err = Choose(bufio.NewReader(strings.NewReader("2\n")), &out, choices)
	if err != nil || c.Addr != "0.0.0.0:8444" {
		t.Fatalf("answer 2: %+v %v", c, err)
	}
	if _, err := Choose(bufio.NewReader(strings.NewReader("9\n")), &out, choices); err == nil {
		t.Fatal("an out-of-range answer was taken")
	}
}
