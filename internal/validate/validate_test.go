// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func refGlob(t testing.TB, pats ...string) []string {
	t.Helper()
	var files []string
	for _, p := range pats {
		m, err := filepath.Glob(filepath.Join("..", "..", "reference", p))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatalf("no files for %v", pats)
	}
	return files
}

// TestExamplesValid_RVAL1: every reference example validates (an empty error list).
func TestExamplesValid_RVAL1(t *testing.T) {
	for _, f := range refGlob(t, "examples/*.yml", "examples/rig/*.yml") {
		t.Run(filepath.Base(f), func(t *testing.T) {
			doc, err := config.Load(f)
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) != 0 {
				t.Errorf("errors: %q", errs)
			}
		})
	}
}

func TestNotAMapping_RVAL17(t *testing.T) {
	for _, doc := range []any{nil, []any{"a"}, "x", int64(3)} {
		if got := Validate(doc); !reflect.DeepEqual(got, []string{"config must be a YAML mapping"}) {
			t.Errorf("Validate(%v) = %q", doc, got)
		}
	}
}

// TestNoCrash_RVAL16: inputs on which the formula raises give at least one error here, never a panic.
func TestNoCrash_RVAL16(t *testing.T) {
	base := "hostname: fw-a\nwan: {match: {mac: \"aa:bb:cc:dd:ee:01\"}, address: 203.0.113.2/29, gateway: 203.0.113.1%s}\n" +
		"lan: {match: {mac: \"aa:bb:cc:dd:ee:02\"}, address: 10.10.0.1/24, dhcp: {range: 10.10.0.100 - 10.10.0.200}%s}\n%s"
	for name, doc := range map[string]string{
		"wan.dns a number":         fmt.Sprintf(base, ", dns: 5", "", ""),
		"forwarders a number":      fmt.Sprintf(base, "", ", dns: {forwarders: 7}", ""),
		"port_forwards a number":   fmt.Sprintf(base, "", "", "firewall: {port_forwards: 3}\n"),
		"to_local entry a list":    fmt.Sprintf(base, "", ", to_local: [[a]]", ""),
		"vlan parent a list":       fmt.Sprintf(base, "", "", "links: [{name: v1, kind: vlan, parent: [a], id: 5}]\n"),
		"dns with a non-map peer":  fmt.Sprintf(base, "", "", "dns: {upstream: {mode: recurse}}\nvpn: {ns1: {transit: 10.9.0.0/30, tunnels: [{name: t1, listen_port: 5, address: 10.8.0.1/24, peers: [oops]}]}}\n"),
		"peers given as a mapping": fmt.Sprintf(base, "", "", "dns: {}\nvpn: {ns1: {transit: 10.9.0.0/30, tunnels: [{name: t1, listen_port: 5, address: 10.8.0.1/24, peers: {a: b}}]}}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := config.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) == 0 {
				t.Error("no error")
			}
		})
	}
}
