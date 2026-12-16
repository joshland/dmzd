// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-API-31: a new phone on the home example's tunnel: the box makes its key pair and the next address, the document gets the public key only, the
// wg-quick file carries the private key that belongs to it, and the QR code is square; without an endpoint the request is refused with the reason.
func TestVPNClient_RAPI31_KeysAddressFileAndQR(t *testing.T) {
	s, cfg := newService(t)
	node, _ := os.ReadFile("../../examples/home/node.yml")
	shared, _ := os.ReadFile("../../examples/home/dmzd.yml")
	doc, err := config.Merge(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	write := func(d string) string {
		if err := os.WriteFile(cfg, []byte(d), 0o640); err != nil {
			t.Fatal(err)
		}
		return homeBase([]byte(d))
	}
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())
	s.ReadBoxFile = func(p string) ([]byte, error) {
		if p == "/etc/dmz/wg/phones/public.key" {
			return []byte(serverPub + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
	h := Handler(s)
	post := func(base, name string) (int, map[string]any) {
		b, _ := json.Marshal(VPNClientRequest{Base: base, Name: name})
		return call(t, h, "POST", VPNClientPath, string(b))
	}

	if code, out := post(write(string(doc)), "kim-phone"); code != 400 || !strings.Contains(out["error"].(string), "endpoint") {
		t.Errorf("without an endpoint: %d %v", code, out)
	}
	withEP := strings.Replace(string(doc), "listen_port: 51820", "listen_port: 51820\n        endpoint: home.example.net:51820", 1)
	code, out := post(write(withEP), "kim-phone")
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	conf, _ := out["conf"].(string)
	newDoc, _ := out["document"].(string)
	var priv string
	for _, l := range strings.Split(conf, "\n") {
		if k, ok := strings.CutPrefix(l, "PrivateKey = "); ok {
			priv = k
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(priv)
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatalf("the file's private key: %v\n%s", err, conf)
	}
	pub := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	qr, _ := out["qr"].(map[string]any)
	rows, _ := qr["rows"].([]any)
	tests := []struct {
		name string
		ok   bool
	}{
		{"the next free address (.2 and .3 are taken)", out["address"] == "10.99.0.4/24"},
		{"the document has the peer with its public key", strings.Contains(newDoc, "kim-phone") && strings.Contains(newDoc, pub) && strings.Contains(newDoc, "10.99.0.4")},
		{"the document never has the private key", !strings.Contains(newDoc, priv)},
		{"the file names the box's key and endpoint", strings.Contains(conf, "PublicKey = "+serverPub) && strings.Contains(conf, "Endpoint = home.example.net:51820")},
		{"the other peers stay", strings.Contains(newDoc, "alex-phone") && strings.Contains(newDoc, "sam-laptop")},
		{"the QR code is square", len(rows) > 20 && float64(len(rows)) == qr["size"] && len(rows[0].(string)) == len(rows)},
		{"a plan", out["plan"] != nil},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s\n%s", tc.name, newDoc)
		}
	}
	if needScope("POST", VPNClientPath) != "plan" {
		t.Error("POST /v1/vpn/client is not scope plan")
	}
}
