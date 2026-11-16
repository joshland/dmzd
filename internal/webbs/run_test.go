// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRun_OverTLS_RWEB2 starts the real listener, makes the certificate, logs in with the code over TLS, checks a draft and saves
// it. The client does not verify the self-signed certificate: the test checks the fingerprint the server reports instead.
func TestRun_OverTLS_RWEB2(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback port:", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	out, state := t.TempDir(), t.TempDir()
	fpc := make(chan string, 1)
	s, err := New(Options{Listen: addr, OutDir: out, StateDir: state, Code: "tlscode", Ready: func(fp string) { fpc <- fp }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var saved Saved
	go func() {
		sv, err := s.Run(ctx)
		saved = sv
		done <- err
	}()

	var fp string
	select {
	case fp = <-fpc:
	case err := <-done:
		t.Fatalf("Run returned before listening: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("listener did not open")
	}
	if len(fp) != 64 {
		t.Fatalf("fingerprint %q is not a SHA-256", fp)
	}
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{
		Jar:           jar,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}},
	}
	base := "https://" + addr
	resp, err := cl.PostForm(base+"/login", url.Values{"code": {"tlscode"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	v := url.Values{"topology": {Standalone}, "hostname": {"fw-tls"}, "wan_name": {"wan0"}, "wan_mac": {"aa:bb:cc:dd:ee:01"},
		"wan_address": {"dhcp"}, "lan_name": {"lan0"}, "lan_mac": {"aa:bb:cc:dd:ee:02"}, "lan_address": {"10.10.0.1/24"},
		"dhcp": {"on"}, "lan_dns": {"on"}, "dhcp_from": {"10.10.0.100"}, "dhcp_to": {"10.10.0.253"}, "role": {"primary"}, "vrid": {"10"}}
	resp, err = cl.PostForm(base+"/save", v)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Saved") {
		t.Fatalf("save: %d\n%s", resp.StatusCode, body)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the save")
	}
	if saved.Path != filepath.Join(out, "gateway.yml") || saved.Fingerprint != fp {
		t.Fatalf("saved %+v, fingerprint %s", saved, fp)
	}
	b, err := os.ReadFile(saved.Path)
	if err != nil || len(Validate(b)) != 0 {
		t.Fatalf("saved file: %v %v", err, Validate(b))
	}
	if _, err := os.Stat(filepath.Join(state, "cert.pem")); err != nil {
		t.Fatalf("certificate not written: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(state, "key.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", fi, err)
	}
}
