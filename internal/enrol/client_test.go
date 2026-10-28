// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"errors"
	"strings"
	"testing"
)

type fakeKG struct{ priv, pub string }

func (f fakeKG) GenKey() (string, error)         { return f.priv + "\n", nil }
func (f fakeKG) PubKey(p string) (string, error) { return f.pub + "\n", nil }
func (f fakeKG) GenPSK() (string, error)         { return keyA, nil }

func TestClientDir_RENR10(t *testing.T) {
	for _, c := range []struct {
		root      bool
		xdg, home string
		want      string
	}{
		{true, "/x", "/h", "/etc/dmz-client"}, {false, "/x", "/h", "/x/dmz-client"}, {false, "", "/h", "/h/.config/dmz-client"},
	} {
		if got := DefaultClientDir(c.root, c.xdg, c.home); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
	p := ClientPaths("/d")
	if p.Private != "/d/private.key" || p.Public != "/d/public.key" || p.PendingPath("a1") != "/d/pending/a1.json" || p.ConfPath("wgr0") != "/d/wgr0.conf" {
		t.Errorf("%+v", p)
	}
}

func TestClientInitAndRequest_RENR10(t *testing.T) {
	priv, pub, fp, err := ClientInit(fakeKG{keyS, keyA})
	if err != nil || priv != keyS || pub != keyA || fp != "2093-EEED-0698-4692" {
		t.Errorf("%q %q %q %v", priv, pub, fp, err)
	}
	req, blob, pending, err := ClientRequest("/d", keyA+"\n", "josh-laptop", "wgr0", "", 1700000000)
	if err != nil || blob != vecReq || req.Created != 1700000000 {
		t.Errorf("%+v %v", req, err)
	}
	if back, err := ParseStored(pending); err != nil || back != req {
		t.Errorf("pending file: %+v %v", back, err)
	}
	if _, _, _, err := ClientRequest("/d", "", "x1", "", "", 1); err == nil || err.Error() != "no key in /d: run `dmz-client init` first" {
		t.Errorf("%v", err)
	}
	if _, _, _, err := ClientRequest("/d", keyA, "Bad Name", "", "", 1); err == nil {
		t.Error("bad name")
	}
}

func TestImportResponse_RENR10(t *testing.T) {
	req, _, pending, _ := ClientRequest("/d", keyA, "josh-laptop", "wgr0", "", 5)
	resp := func(name, tun string, allowed ...string) string {
		r, err := NewResponse(name, keyS, "vpn.example.net:51820", "10.99.0.4/24", tun, []string{"10.10.0.254"}, allowed, "", 25)
		if err != nil {
			t.Fatal(err)
		}
		return r.Encode()
	}
	in := func(blob string, pend []byte, pubOut string) ImportInput {
		return ImportInput{Dir: "/d", Blob: blob, PrivateKey: keyS + "\n", PubKey: func(string) (string, error) { return pubOut, nil },
			Pending: func(n string) ([]byte, bool) {
				if pend == nil || n != req.Name {
					return nil, false
				}
				return pend, true
			}}
	}
	ok, err := ImportResponse(in(resp("josh-laptop", "wgr0", "0.0.0.0/0"), pending, keyA+"\n"))
	if err != nil || !ok.Full || !strings.Contains(ok.Config, "PrivateKey = "+keyS) || ok.Response.ServerFingerprint != "C6DA-7B90-E9D9-100B" {
		t.Fatalf("%+v %v", ok, err)
	}
	if r, _ := ImportResponse(in(resp("josh-laptop", "wgr0", "10.99.0.0/24"), pending, keyA)); r == nil || r.Full {
		t.Error("split routing is not full")
	}
	noKey := in(resp("josh-laptop", "wgr0", "10.99.0.0/24"), pending, keyA)
	noKey.PrivateKey = ""
	for name, c := range map[string]struct {
		in   ImportInput
		want string
	}{
		"no key":        {noKey, "no key in /d: run `dmz-client init` first"},
		"garbage":       {in("hello", pending, keyA), "not a dmz-resp1 blob (expected prefix 'dmz-resp1:')"},
		"other machine": {in(resp("someone-else", "wgr0", "10.99.0.0/24"), pending, keyA), "no pending request named 'someone-else' in /d (was this response meant for another machine?)"},
		"no pending":    {in(resp("josh-laptop", "wgr0", "10.99.0.0/24"), nil, keyA), "no pending request named 'josh-laptop' in /d (was this response meant for another machine?)"},
		"wrong tunnel":  {in(resp("josh-laptop", "other", "10.99.0.0/24"), pending, keyA), "response is for tunnel 'other' but the request asked for 'wgr0'"},
		"key changed":   {in(resp("josh-laptop", "wgr0", "10.99.0.0/24"), pending, keyS), "our key changed since the request was made; send a new request"},
	} {
		if _, err := ImportResponse(c.in); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	failing := in(resp("josh-laptop", "wgr0", "10.99.0.0/24"), pending, "")
	failing.PubKey = func(string) (string, error) { return "", errors.New("wg: not found") }
	if _, err := ImportResponse(failing); err == nil || err.Error() != "our key changed since the request was made; send a new request" {
		t.Errorf("%v", err)
	}
	// a request that named no tunnel accepts any
	free, _, pend2, _ := ClientRequest("/d", keyA, "josh-laptop", "", "", 5)
	_ = free
	if _, err := ImportResponse(in(resp("josh-laptop", "other", "10.99.0.0/24"), pend2, keyA)); err != nil {
		t.Errorf("%v", err)
	}
	if !MatchFingerprint(" c6da-7b90-e9d9-100b\n", "C6DA-7B90-E9D9-100B") || MatchFingerprint("AAAA-BBBB-CCCC-DDDD", "C6DA-7B90-E9D9-100B") {
		t.Error("fingerprint match")
	}
}
