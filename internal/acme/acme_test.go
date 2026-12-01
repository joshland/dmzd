// SPDX-License-Identifier: GPL-2.0-only

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testClient(t *testing.T, f *fakeCA) *Client {
	key, err := newAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	return &Client{DirectoryURL: f.url("/directory"), Key: key, PollInterval: 5 * time.Millisecond, PollLimit: 100}
}

func TestThumbprint_RACME3_StableAndKeyAuthorization(t *testing.T) {
	// stable, 43 characters (SHA-256 base64url)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, b := Thumbprint(&k.PublicKey), Thumbprint(&k.PublicKey)
	if a != b || len(a) != 43 {
		t.Fatalf("thumbprint %q is not a stable 43 character base64url SHA-256", a)
	}
	if ka := KeyAuthorization("tok", &k.PublicKey); ka != "tok."+a {
		t.Fatalf("key authorization %q", ka)
	}
}

func TestObtain_RACME1_WholeOrderOverHTTP01(t *testing.T) {
	f := newFakeCA(t)
	var rsp Responder
	bound, stop, err := rsp.Open("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	f.ChallengeBase = "http://" + bound
	c := testClient(t, f)
	ctx := context.Background()
	if err := c.Register(ctx); err != nil {
		t.Fatal(err)
	}
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	names := []string{"fw.example.org", "fw2.example.org"}
	chain, err := c.Obtain(ctx, names, certKey, rsp.Present)
	if err != nil {
		t.Fatal(err)
	}
	blk, rest := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(leaf.DNSNames, ",") != strings.Join(names, ",") {
		t.Fatalf("names %v", leaf.DNSNames)
	}
	if pk, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&certKey.PublicKey) {
		t.Fatal("the certificate is not for the key that made the CSR")
	}
	if b2, _ := pem.Decode(rest); b2 == nil {
		t.Fatal("the chain lacks the issuer")
	}
	if len(f.Issued) != 1 {
		t.Fatalf("issued %d certificates", len(f.Issued))
	}
	// R-ACME-4: nothing is pending afterwards
	resp, err := http.Get(f.ChallengeBase + challengePrefix + "anything")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 || len(rsp.pending) != 0 {
		t.Fatalf("a token is left pending (%d, %d)", resp.StatusCode, len(rsp.pending))
	}
}

func TestObtain_RACME2_ChallengeNotReachableFails(t *testing.T) {
	f := newFakeCA(t)
	var rsp Responder
	dead := httptest.NewServer(http.NotFoundHandler()) // answers, but is not the responder
	defer dead.Close()
	f.ChallengeBase = dead.URL
	c := testClient(t, f)
	ctx := context.Background()
	if err := c.Register(ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err := c.Obtain(ctx, []string{"fw.example.org"}, key, rsp.Present)
	var p *Problem
	if err == nil || !errors.As(err, &p) || !strings.Contains(err.Error(), "validation failed") {
		t.Fatalf("want a validation failure carrying the server's problem, got %v", err)
	}
	if len(f.Issued) != 0 {
		t.Fatal("a certificate was issued without a validated challenge")
	}
}

func TestObtain_RACME1_BadNonceIsRetriedOnce(t *testing.T) {
	f := newFakeCA(t)
	f.BadNonceOnce = true
	c := testClient(t, f)
	if err := c.Register(context.Background()); err != nil {
		t.Fatalf("one badNonce must be retried: %v", err)
	}
	if f.Accounts != 1 {
		t.Fatalf("accounts %d", f.Accounts)
	}
}

func TestRegister_RACME1_SameKeyFindsTheSameAccount(t *testing.T) {
	f := newFakeCA(t)
	c := testClient(t, f)
	if err := c.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	kid := c.kid
	c2 := &Client{DirectoryURL: c.DirectoryURL, Key: c.Key, PollInterval: time.Millisecond}
	if err := c2.Register(context.Background()); err != nil || c2.kid != kid || f.Accounts != 1 {
		t.Fatalf("second register: %v, kid %q vs %q, accounts %d", err, c2.kid, kid, f.Accounts)
	}
}

func TestCheckNames_RACME2(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		ok   bool
	}{
		{"one name", []string{"fw.example.org"}, true},
		{"two names", []string{"a.example.org", "b.example.org"}, true},
		{"none", nil, false},
		{"wildcard", []string{"*.example.org"}, false},
		{"IPv4", []string{"203.0.113.9"}, false},
		{"IPv6", []string{"2001:db8::1"}, false},
		{"no dot", []string{"firewall"}, false},
		{"empty", []string{""}, false},
		{"with a slash", []string{"a/b.example.org"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckNames(tc.in); (err == nil) != tc.ok {
				t.Fatalf("CheckNames(%v) = %v", tc.in, err)
			}
		})
	}
}

func TestResponder_RACME4_OnlyPendingTokensAndOnlyGet(t *testing.T) {
	var r Responder
	cleanup, err := r.Present("tok-1_A", "tok-1_A.thumb")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	get := func(method, path string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, tc := range []struct {
		name, method, path string
		code               int
		body               string
	}{
		{"pending token", "GET", challengePrefix + "tok-1_A", 200, "tok-1_A.thumb"},
		{"unknown token", "GET", challengePrefix + "other", 404, ""},
		{"other path", "GET", "/", 404, ""},
		{"traversal", "GET", challengePrefix + "../x", 404, ""},
		{"post", "POST", challengePrefix + "tok-1_A", 405, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := get(tc.method, tc.path)
			if code != tc.code || (tc.body != "" && body != tc.body) {
				t.Fatalf("%s %s: %d %q", tc.method, tc.path, code, body)
			}
		})
	}
	cleanup()
	if code, _ := get("GET", challengePrefix+"tok-1_A"); code != 404 {
		t.Fatalf("a withdrawn token answers %d", code)
	}
	if _, err := r.Present("bad token!", "x"); err == nil {
		t.Fatal("a token outside base64url was accepted")
	}
}

func TestResponderOpen_RACME4_NeverAWildcardAndClosedAfterStop(t *testing.T) {
	var r Responder
	for _, a := range []string{"0.0.0.0:0", "[::]:0", "localhost:0", ":0", "nonsense"} {
		if _, _, err := r.Open(a); err == nil {
			t.Fatalf("Open(%q) must refuse", a)
		}
	}
	bound, stop, err := r.Open("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.Get("http://" + bound + challengePrefix + "x"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	stop()
	if _, err := (&http.Client{Timeout: time.Second}).Get("http://" + bound + "/"); err == nil {
		t.Fatal("the port is still open after stop")
	}
}

func TestStore_RACME6_ModesAtomicAndAccountKeyKept(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "acme")}
	k1, err := s.AccountKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := s.AccountKey()
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("the account key changed on the second read: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, "account.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("account.key mode %v", fi.Mode().Perm())
	}
	// a file that is not a key is an error and is never replaced
	if err := os.WriteFile(filepath.Join(s.Dir, "account.key"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AccountKey(); err == nil {
		t.Fatal("a damaged account key was replaced silently")
	}
	if b, _ := os.ReadFile(filepath.Join(s.Dir, "account.key")); string(b) != "junk" {
		t.Fatal("the damaged account key was overwritten")
	}

	if err := s.SaveCert("fw.example.org", []byte("CHAIN"), []byte("KEY")); err != nil {
		t.Fatal(err)
	}
	for f, m := range map[string]os.FileMode{"fullchain.pem": 0o644, "privkey.pem": 0o600} {
		fi, err := os.Stat(filepath.Join(s.Dir, "fw.example.org", f))
		if err != nil || fi.Mode().Perm() != m {
			t.Fatalf("%s: %v %v", f, err, fi)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(s.Dir, "fw.example.org"))
	if len(ents) != 2 {
		t.Fatalf("temporary files left behind: %v", ents)
	}
	for _, bad := range []string{"", "..", "a/b", "."} {
		if err := s.SaveCert(bad, nil, nil); err == nil {
			t.Fatalf("SaveCert(%q) must refuse", bad)
		}
	}
}

func TestStore_RACME6_OrderToDiskToLeaf(t *testing.T) {
	f := newFakeCA(t)
	var rsp Responder
	bound, stop, err := rsp.Open("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	f.ChallengeBase = "http://" + bound
	s := Store{Dir: t.TempDir()}
	key, err := s.AccountKey()
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{DirectoryURL: f.url("/directory"), Key: key, PollInterval: 5 * time.Millisecond}
	if err := c.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain, err := c.Obtain(context.Background(), []string{"fw.example.org"}, ck, rsp.Present)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(ck)
	if err := s.SaveCert("fw.example.org", chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	leaf, err := s.LoadLeaf("fw.example.org")
	if err != nil || leaf.DNSNames[0] != "fw.example.org" {
		t.Fatalf("leaf %v %v", leaf, err)
	}
	if _, err := s.LoadLeaf("none.example.org"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing certificate must be ErrNotExist, got %v", err)
	}
}

func TestNeedsRenewal_RACME7(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	leaf := func(left time.Duration, names ...string) *x509.Certificate {
		return &x509.Certificate{NotAfter: now.Add(left), DNSNames: names}
	}
	day := 24 * time.Hour
	for _, tc := range []struct {
		name  string
		leaf  *x509.Certificate
		names []string
		want  bool
	}{
		{"none yet", nil, []string{"a.example.org"}, true},
		{"60 days left", leaf(60*day, "a.example.org"), []string{"a.example.org"}, false},
		{"31 days left", leaf(31*day, "a.example.org"), []string{"a.example.org"}, false},
		{"exactly 30 days left", leaf(30*day, "a.example.org"), []string{"a.example.org"}, true},
		{"29 days left", leaf(29*day, "a.example.org"), []string{"a.example.org"}, true},
		{"expired", leaf(-day, "a.example.org"), []string{"a.example.org"}, true},
		{"a name was added", leaf(60*day, "a.example.org"), []string{"a.example.org", "b.example.org"}, true},
		{"a name was dropped", leaf(60*day, "a.example.org", "b.example.org"), []string{"a.example.org"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NeedsRenewal(tc.leaf, tc.names, now); got != tc.want {
				t.Fatalf("NeedsRenewal = %v, want %v", got, tc.want)
			}
		})
	}
	end := now.Add(90 * day)
	if got := RenewAt(end); !got.Equal(end.Add(-30 * day)) {
		t.Fatalf("RenewAt = %v", got)
	}
}

func TestConstants_RACME1_StagingIsLetsEncryptStaging(t *testing.T) {
	if !strings.Contains(LetsEncryptStaging, "acme-staging-v02") || !strings.HasPrefix(LetsEncryptProduction, "https://acme-v02.") {
		t.Fatal("directory URLs")
	}
}
