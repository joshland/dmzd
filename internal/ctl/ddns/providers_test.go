// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
)

const provDoc = `schema_version: 2
hostname: fw
wan: {name: wan0, match: {name: eth0}, address: dhcp}
lan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}
ddns:
  - {provider: dyndns2, name: home.example.com, secret_file: /etc/dmz/ddns/dyn.secret, options: {server: members.dyndns.org}}
  - {provider: porkbun, name: vpn.example.com, zone: example.com, ttl: 600, secret_file: /etc/dmz/ddns/pork.secret}
`

type fakeClient struct {
	reqs *[]dd.Request
	fail bool
}

func (f fakeClient) Update(_ context.Context, r dd.Request) (string, error) {
	*f.reqs = append(*f.reqs, r)
	if f.fail { // a provider that echoes what it was sent: the update must not print it
		return "", errors.New("the provider said no to " + strings.TrimSpace(r.Secret))
	}
	return "good " + r.IP, nil
}

// TestUpdate_RDNS32_CommonInterface: an entry of a provider on the common interface is sent as a Request (name, address, TTL, zone, the options, the whole
// secret file); the result is printed; an error that repeats the secret is printed without it; a changed option sends the name again.
func TestUpdate_RDNS32_CommonInterface(t *testing.T) {
	e := newEnv(t, 0o600)
	os.WriteFile(filepath.Join(e.root, "gateway.yml"), []byte(provDoc), 0o644)
	for n, c := range map[string]string{"dyn.secret": "alice:very-secret-pw\n", "pork.secret": "pk1_abc:sk1_def_long\n"} {
		os.WriteFile(filepath.Join(e.root, "etc/dmz/ddns", n), []byte(c), 0o600)
	}
	var reqs []dd.Request
	fail := false
	old := dd.NewClient
	dd.NewClient = func(string) (dd.Client, error) { return fakeClient{&reqs, fail}, nil }
	t.Cleanup(func() { dd.NewClient = old })

	if rc := e.ctl("update", "--if-changed"); rc != 0 {
		t.Fatalf("rc %d: %s %s", rc, e.out, e.err)
	}
	want := []dd.Request{
		{Name: "home.example.com", IP: "198.51.100.7", TTL: 300, Secret: "alice:very-secret-pw\n", Opt: map[string]string{"server": "members.dyndns.org"}},
		{Name: "vpn.example.com", IP: "198.51.100.7", TTL: 600, Zone: "example.com", Secret: "pk1_abc:sk1_def_long\n"},
	}
	if !reflect.DeepEqual(reqs, want) {
		t.Errorf("requests\n got %+v\nwant %+v", reqs, want)
	}
	if !strings.Contains(e.out.String(), "home.example.com: 198.51.100.7 (good 198.51.100.7)") {
		t.Errorf("out: %s", e.out)
	}
	if st := e.state(); !st["home.example.com"].OK || st["home.example.com"].Zone != "" {
		t.Errorf("state %+v", st)
	}
	reqs = nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(reqs) != 0 {
		t.Errorf("unchanged run: rc %d, %d requests", rc, len(reqs))
	}
	// a changed option is a changed setting: the name is sent again
	os.WriteFile(filepath.Join(e.root, "gateway.yml"), []byte(strings.Replace(provDoc, "members.dyndns.org", "dynupdate.no-ip.com", 1)), 0o644)
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(reqs) != 1 || reqs[0].Opt["server"] != "dynupdate.no-ip.com" {
		t.Errorf("changed option: rc %d, %+v", rc, reqs)
	}
	// an error that repeats the secret
	fail = true
	if rc := e.ctl("update", "--name", "home.example.com"); rc != 1 {
		t.Errorf("failing update: rc %d", rc)
	}
	raw, _ := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/ddns.json"))
	if all := e.out.String() + e.err.String() + string(raw); strings.Contains(all, "very-secret-pw") || !strings.Contains(e.err.String(), "(secret)") {
		t.Errorf("the secret leaked or was not hidden: %s", all)
	}
}

// TestEdit_RDNS32_AddWithOptions: `ddns add --provider dyndns2 --option server=...` writes the options mapping, validates the entry (a missing required
// option is refused and the file stays), and the same entry again is "no change".
func TestEdit_RDNS32_AddWithOptions(t *testing.T) {
	e := newEnv(t, 0o600)
	cfgPath := filepath.Join(e.root, "gateway.yml")
	before, _ := os.ReadFile(cfgPath)
	if rc := e.ctl("add", "x.example.net", "--provider", "dyndns2", "--no-apply"); rc == 0 || !strings.Contains(e.err.String(), "options.server: required for dyndns2") {
		t.Fatalf("without the server: rc %d: %s %s", rc, e.out, e.err)
	}
	if after, _ := os.ReadFile(cfgPath); string(after) != string(before) {
		t.Error("the file changed on a refused add")
	}
	args := []string{"add", "x.example.net", "--provider", "dyndns2", "--option", "server=members.dyndns.org", "--no-apply"}
	if rc := e.ctl(args...); rc != 0 {
		t.Fatalf("add: rc %d: %s %s", rc, e.out, e.err)
	}
	b, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(b), "server: members.dyndns.org") || !strings.Contains(string(b), "secret_file: /etc/dmz/ddns/dyndns2.secret") {
		t.Errorf("the entry is not in the file:\n%s", b)
	}
	if rc := e.ctl(args...); rc != 0 || !strings.Contains(e.out.String(), "no change") {
		t.Errorf("the same entry again: rc %d: %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("add", "y.example.net", "--provider", "dyndns2", "--option", "server", "--no-apply"); rc == 0 || !strings.Contains(e.err.String(), "use KEY=VALUE") {
		t.Errorf("a bad --option: rc %d: %s", rc, e.err)
	}
}
