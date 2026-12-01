// SPDX-License-Identifier: GPL-2.0-only

package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCA is an in-process ACME server (RFC 8555 subset): directory, nonces, account, order, authorization with an http-01 challenge it validates by
// fetching the token from ChallengeBase, finalize and the certificate. It verifies every JWS.
type fakeCA struct {
	t   *testing.T
	srv *httptest.Server

	ChallengeBase string // where the "internet" reaches the responder
	BadNonceOnce  bool   // answer the first POST with badNonce

	mu       sync.Mutex
	nonces   map[string]bool
	accounts map[string]*ecdsa.PublicKey // account URL -> key
	orders   map[string]*fakeOrder
	auths    map[string]*fakeAuth
	caKey    *ecdsa.PrivateKey
	caCert   *x509.Certificate
	Issued   [][]string // names of every certificate issued
	Orders   int
	Accounts int
}

type fakeAuth struct {
	name, token, status, errText string
	acct                         *ecdsa.PublicKey
}

type fakeOrder struct {
	names  []string
	auths  []string
	status string
	cert   []byte
}

func newFakeCA(t *testing.T) *fakeCA {
	f := &fakeCA{t: t, nonces: map[string]bool{}, accounts: map[string]*ecdsa.PublicKey{}, orders: map[string]*fakeOrder{}, auths: map[string]*fakeAuth{}}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake ACME CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &f.caKey.PublicKey, f.caKey)
	f.caCert, _ = x509.ParseCertificate(der)
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCA) url(p string) string { return f.srv.URL + p }

func (f *fakeCA) newNonce(w http.ResponseWriter) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	n := base64.RawURLEncoding.EncodeToString(b)
	f.mu.Lock()
	f.nonces[n] = true
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", n)
}

func (f *fakeCA) problem(w http.ResponseWriter, status int, typ, detail string) {
	f.newNonce(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Type: "urn:ietf:params:acme:error:" + typ, Detail: detail, Status: status})
}

// parse verifies the JWS of r and returns the payload (empty for POST-as-GET), the key that signed it and whether it was embedded (newAccount).
func (f *fakeCA) parse(w http.ResponseWriter, r *http.Request) (payload []byte, pub *ecdsa.PublicKey, embedded bool, ok bool) {
	body, _ := io.ReadAll(r.Body)
	var j struct{ Protected, Payload, Signature string }
	if json.Unmarshal(body, &j) != nil {
		f.problem(w, 400, "malformed", "not a JWS")
		return
	}
	pb, _ := base64.RawURLEncoding.DecodeString(j.Protected)
	var p struct {
		Alg, Nonce, URL, Kid string
		Jwk                  *jwk
	}
	if json.Unmarshal(pb, &p) != nil || p.Alg != "ES256" {
		f.problem(w, 400, "malformed", "bad protected header")
		return
	}
	if p.URL != f.url(r.URL.Path) {
		f.problem(w, 400, "unauthorized", "url in the JWS differs from the request")
		return
	}
	f.mu.Lock()
	good := f.nonces[p.Nonce]
	delete(f.nonces, p.Nonce)
	bad := f.BadNonceOnce
	f.BadNonceOnce = false
	f.mu.Unlock()
	if !good || bad {
		f.problem(w, 400, "badNonce", "bad nonce")
		return
	}
	if p.Jwk != nil {
		x, _ := base64.RawURLEncoding.DecodeString(p.Jwk.X)
		y, _ := base64.RawURLEncoding.DecodeString(p.Jwk.Y)
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		embedded = true
	} else {
		f.mu.Lock()
		pub = f.accounts[p.Kid]
		f.mu.Unlock()
		if pub == nil {
			f.problem(w, 401, "accountDoesNotExist", "unknown account")
			return
		}
	}
	sig, _ := base64.RawURLEncoding.DecodeString(j.Signature)
	h := sha256.Sum256([]byte(j.Protected + "." + j.Payload))
	if len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		f.problem(w, 403, "unauthorized", "bad signature")
		return
	}
	payload, _ = base64.RawURLEncoding.DecodeString(j.Payload)
	return payload, pub, embedded, true
}

func (f *fakeCA) reply(w http.ResponseWriter, status int, loc string, v any) {
	f.newNonce(w)
	if loc != "" {
		w.Header().Set("Location", loc)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *fakeCA) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/directory" {
		f.reply(w, 200, "", map[string]string{"newNonce": f.url("/nonce"), "newAccount": f.url("/acct"), "newOrder": f.url("/order")})
		return
	}
	if p == "/nonce" {
		f.newNonce(w)
		w.WriteHeader(200)
		return
	}
	payload, pub, embedded, ok := f.parse(w, r)
	if !ok {
		return
	}
	switch {
	case p == "/acct":
		if !embedded {
			f.problem(w, 400, "malformed", "newAccount needs the key itself")
			return
		}
		var req struct{ TermsOfServiceAgreed bool }
		_ = json.Unmarshal(payload, &req)
		if !req.TermsOfServiceAgreed {
			f.problem(w, 403, "userActionRequired", "agree to the terms")
			return
		}
		kid := f.url("/acct/" + Thumbprint(pub))
		f.mu.Lock()
		if f.accounts[kid] == nil {
			f.Accounts++
		}
		f.accounts[kid] = pub
		f.mu.Unlock()
		f.reply(w, 201, kid, map[string]string{"status": "valid"})
	case embedded:
		f.problem(w, 400, "malformed", "an account URL is needed")
	case p == "/order":
		var req struct {
			Identifiers []struct{ Type, Value string }
		}
		_ = json.Unmarshal(payload, &req)
		o := &fakeOrder{status: "pending"}
		f.mu.Lock()
		f.Orders++
		id := fmt.Sprintf("/o/%d", f.Orders)
		for i, x := range req.Identifiers {
			o.names = append(o.names, x.Value)
			tb := make([]byte, 16)
			_, _ = rand.Read(tb)
			aid := fmt.Sprintf("/a/%d-%d", f.Orders, i)
			f.auths[aid] = &fakeAuth{name: x.Value, token: base64.RawURLEncoding.EncodeToString(tb), status: "pending", acct: pub}
			o.auths = append(o.auths, f.url(aid))
		}
		f.orders[id] = o
		f.mu.Unlock()
		f.reply(w, 201, f.url(id), f.orderJSON(id, o))
	case strings.HasPrefix(p, "/o/"):
		f.mu.Lock()
		o := f.orders[p]
		f.mu.Unlock()
		if o == nil {
			f.problem(w, 404, "malformed", "no such order")
			return
		}
		f.reply(w, 200, "", f.orderJSON(p, o))
	case strings.HasPrefix(p, "/fin/"):
		f.finalize(w, "/o/"+strings.TrimPrefix(p, "/fin/"), payload)
	case strings.HasPrefix(p, "/a/"):
		f.mu.Lock()
		a := f.auths[p]
		f.mu.Unlock()
		if a == nil {
			f.problem(w, 404, "malformed", "no such authorization")
			return
		}
		f.reply(w, 200, "", f.authJSON(p, a))
	case strings.HasPrefix(p, "/c/"):
		f.challenge(w, "/a/"+strings.TrimPrefix(p, "/c/"))
	case strings.HasPrefix(p, "/cert/"):
		f.mu.Lock()
		o := f.orders["/o/"+strings.TrimPrefix(p, "/cert/")]
		f.mu.Unlock()
		if o == nil || o.cert == nil {
			f.problem(w, 404, "malformed", "no certificate")
			return
		}
		f.newNonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(o.cert)
	default:
		f.problem(w, 404, "malformed", "unknown path")
	}
}

func (f *fakeCA) orderJSON(id string, o *fakeOrder) map[string]any {
	n := strings.TrimPrefix(id, "/o/")
	m := map[string]any{"status": o.status, "authorizations": o.auths, "finalize": f.url("/fin/" + n)}
	if o.cert != nil {
		m["certificate"] = f.url("/cert/" + n)
	}
	return m
}

func (f *fakeCA) authJSON(id string, a *fakeAuth) map[string]any {
	ch := map[string]any{"type": "http-01", "url": f.url("/c/" + strings.TrimPrefix(id, "/a/")), "token": a.token, "status": a.status}
	if a.errText != "" {
		ch["error"] = Problem{Type: "urn:ietf:params:acme:error:unauthorized", Detail: a.errText, Status: 403}
	}
	return map[string]any{"status": a.status, "identifier": map[string]string{"type": "dns", "value": a.name}, "challenges": []any{ch}}
}

// challenge validates by fetching the token from the responder, as the real server does from the internet, and answers at once with the result
// (a real server answers "processing" first; the client polls the authorization either way).
func (f *fakeCA) challenge(w http.ResponseWriter, authID string) {
	f.mu.Lock()
	a := f.auths[authID]
	f.mu.Unlock()
	if a == nil {
		f.problem(w, 404, "malformed", "no such challenge")
		return
	}
	want := a.token + "." + Thumbprint(a.acct)
	got := ""
	resp, err := http.Get(f.ChallengeBase + challengePrefix + a.token)
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			got = string(b)
		}
	}
	f.mu.Lock()
	if got == want {
		a.status = "valid"
	} else {
		a.status, a.errText = "invalid", "the key authorization at "+a.name+" is not the expected one"
	}
	f.mu.Unlock()
	f.reply(w, 200, "", map[string]string{"status": "processing"})
}

func (f *fakeCA) finalize(w http.ResponseWriter, id string, payload []byte) {
	f.mu.Lock()
	o := f.orders[id]
	f.mu.Unlock()
	if o == nil {
		f.problem(w, 404, "malformed", "no such order")
		return
	}
	for _, aid := range o.auths {
		f.mu.Lock()
		st := f.auths[strings.TrimPrefix(aid, f.srv.URL)].status
		f.mu.Unlock()
		if st != "valid" {
			f.problem(w, 403, "orderNotReady", "an authorization is not valid")
			return
		}
	}
	var req struct{ CSR string }
	_ = json.Unmarshal(payload, &req)
	der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		f.problem(w, 400, "badCSR", "bad CSR")
		return
	}
	if strings.Join(csr.DNSNames, ",") != strings.Join(o.names, ",") {
		f.problem(w, 400, "badCSR", "the CSR names differ from the order")
		return
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf, err := x509.CreateCertificate(rand.Reader, tpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		f.problem(w, 500, "serverInternal", err.Error())
		return
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})...)
	f.mu.Lock()
	o.cert, o.status = chain, "valid"
	f.Issued = append(f.Issued, o.names)
	f.mu.Unlock()
	f.reply(w, 200, "", f.orderJSON(id, o))
}
