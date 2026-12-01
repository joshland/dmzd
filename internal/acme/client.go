// SPDX-License-Identifier: GPL-2.0-only

// Package acme is a small ACME (RFC 8555) client for Let's Encrypt over HTTP-01, standard library only (Q-SEC-5, R-ACME-1 to R-ACME-4, R-ACME-6, R-ACME-7): the account key
// signs JWS with ES256; Obtain runs an order from newOrder to the downloaded chain. The challenge is answered by a Responder the caller mounts for
// the length of the order. Nothing here is wired into dmzd serve yet.
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Directory URLs of Let's Encrypt. Tests never dial them.
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Problem is an RFC 7807 error document of the server.
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *Problem) Error() string {
	return fmt.Sprintf("acme: %s (%s, http %d)", p.Detail, p.Type, p.Status)
}

type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

// Client is one account on one ACME server. Key is the account key (R-ACME-6); HTTP may be nil (a client with a 30 s timeout).
type Client struct {
	DirectoryURL string
	Key          *ecdsa.PrivateKey
	Contact      []string // "mailto:..." URLs, optional
	HTTP         *http.Client
	PollInterval time.Duration // between polls of an authorization or an order; 2 s when zero
	PollLimit    int           // polls before giving up; 60 when zero

	dir   directory
	kid   string
	nonce string
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) interval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return 2 * time.Second
}

func (c *Client) limit() int {
	if c.PollLimit > 0 {
		return c.PollLimit
	}
	return 60
}

func (c *Client) do(ctx context.Context, method, url string, body []byte) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/jose+json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		c.nonce = n
	}
	return resp, b, err
}

func (c *Client) loadDirectory(ctx context.Context) error {
	if c.dir.NewOrder != "" {
		return nil
	}
	resp, b, err := c.do(ctx, http.MethodGet, c.DirectoryURL, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("acme: directory: http %d", resp.StatusCode)
	}
	var d directory
	if err := json.Unmarshal(b, &d); err != nil || d.NewNonce == "" || d.NewAccount == "" || d.NewOrder == "" {
		return errors.New("acme: the directory is incomplete")
	}
	c.dir = d
	return nil
}

func (c *Client) freshNonce(ctx context.Context) (string, error) {
	if c.nonce != "" {
		n := c.nonce
		c.nonce = ""
		return n, nil
	}
	resp, _, err := c.do(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("acme: the server gave no nonce")
	}
	c.nonce = ""
	return n, nil
}

// post sends a signed request, retrying once on badNonce (RFC 8555 section 6.5). payload nil is a POST-as-GET.
func (c *Client) post(ctx context.Context, url string, payload any) (*http.Response, []byte, error) {
	for attempt := 0; ; attempt++ {
		n, err := c.freshNonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		body, err := signJWS(c.Key, c.kid, n, url, payload)
		if err != nil {
			return nil, nil, err
		}
		resp, b, err := c.do(ctx, http.MethodPost, url, body)
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode >= 400 {
			var p Problem
			_ = json.Unmarshal(b, &p)
			if p.Status == 0 {
				p.Status = resp.StatusCode
			}
			if strings.HasSuffix(p.Type, ":badNonce") && attempt == 0 {
				continue
			}
			return resp, b, &p
		}
		return resp, b, nil
	}
}

// Register makes the account, or finds the one the key already has, and keeps its URL for the later requests. The terms of service are agreed (the
// admin's act of configuring ACME, R-ACME-1).
func (c *Client) Register(ctx context.Context) error {
	if err := c.loadDirectory(ctx); err != nil {
		return err
	}
	pl := map[string]any{"termsOfServiceAgreed": true}
	if len(c.Contact) > 0 {
		pl["contact"] = c.Contact
	}
	c.kid = ""
	resp, _, err := c.post(ctx, c.dir.NewAccount, pl)
	if err != nil {
		return err
	}
	c.kid = resp.Header.Get("Location")
	if c.kid == "" {
		return errors.New("acme: the account has no URL")
	}
	return nil
}

type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
	Error          *Problem `json:"error"`
}

type challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Token  string   `json:"token"`
	Status string   `json:"status"`
	Error  *Problem `json:"error"`
}

type authorization struct {
	Status     string      `json:"status"`
	Challenges []challenge `json:"challenges"`
}

// Present publishes the key authorization of a token on the responder and returns what withdraws it again.
type Present func(token, keyAuth string) (cleanup func(), err error)

// CheckNames refuses a name HTTP-01 cannot validate: a wildcard, an address, an empty or a non-DNS name (R-ACME-2).
func CheckNames(names []string) error {
	if len(names) == 0 {
		return errors.New("acme: no name")
	}
	for _, n := range names {
		if n == "" || strings.Contains(n, "*") {
			return fmt.Errorf("acme: %q: HTTP-01 cannot validate a wildcard or an empty name", n)
		}
		if net.ParseIP(n) != nil {
			return fmt.Errorf("acme: %q is an address, not a name", n)
		}
		if !strings.Contains(n, ".") || strings.ContainsAny(n, " /:@") {
			return fmt.Errorf("acme: %q is not a public DNS name", n)
		}
	}
	return nil
}

// Obtain runs one order for names with the certificate key certKey and returns the PEM chain (leaf first). Register must have run. present is
// called once per authorization, before the server is asked to validate; its cleanup is called when that authorization is done (R-ACME-2, R-ACME-4).
func (c *Client) Obtain(ctx context.Context, names []string, certKey crypto.Signer, present Present) ([]byte, error) {
	if err := CheckNames(names); err != nil {
		return nil, err
	}
	if c.kid == "" {
		return nil, errors.New("acme: Register first")
	}
	ids := make([]map[string]string, len(names))
	for i, n := range names {
		ids[i] = map[string]string{"type": "dns", "value": n}
	}
	resp, b, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids})
	if err != nil {
		return nil, err
	}
	orderURL := resp.Header.Get("Location")
	var o order
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("acme: order: %w", err)
	}
	if orderURL == "" || o.Finalize == "" {
		return nil, errors.New("acme: the order is incomplete")
	}
	for _, au := range o.Authorizations {
		if err := c.authorize(ctx, au, present); err != nil {
			return nil, err
		}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, certKey)
	if err != nil {
		return nil, err
	}
	if _, b, err = c.post(ctx, o.Finalize, map[string]string{"csr": b64(csr)}); err != nil {
		return nil, err
	}
	o = order{}
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	for i := 0; o.Status != "valid"; i++ {
		if o.Status == "invalid" {
			return nil, orderErr(o)
		}
		if i >= c.limit() {
			return nil, errors.New("acme: the order did not finish in time")
		}
		if err := sleep(ctx, c.interval()); err != nil {
			return nil, err
		}
		if _, b, err = c.post(ctx, orderURL, nil); err != nil {
			return nil, err
		}
		o = order{}
		if err := json.Unmarshal(b, &o); err != nil {
			return nil, err
		}
	}
	if o.Certificate == "" {
		return nil, errors.New("acme: the order is valid but has no certificate")
	}
	_, chain, err := c.post(ctx, o.Certificate, nil)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(chain); blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("acme: the certificate download is not PEM")
	}
	return chain, nil
}

func orderErr(o order) error {
	if o.Error != nil {
		return o.Error
	}
	return errors.New("acme: the order is invalid")
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) authorize(ctx context.Context, url string, present Present) error {
	_, b, err := c.post(ctx, url, nil)
	if err != nil {
		return err
	}
	var a authorization
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	if a.Status == "valid" {
		return nil
	}
	var ch *challenge
	for i := range a.Challenges {
		if a.Challenges[i].Type == "http-01" {
			ch = &a.Challenges[i]
		}
	}
	if ch == nil {
		return errors.New("acme: the server offers no http-01 challenge")
	}
	cleanup, err := present(ch.Token, KeyAuthorization(ch.Token, &c.Key.PublicKey))
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}
	if _, _, err := c.post(ctx, ch.URL, map[string]string{}); err != nil {
		return err
	}
	for i := 0; ; i++ {
		if i >= c.limit() {
			return errors.New("acme: the challenge was not validated in time")
		}
		if err := sleep(ctx, c.interval()); err != nil {
			return err
		}
		if _, b, err = c.post(ctx, url, nil); err != nil {
			return err
		}
		a = authorization{}
		if err := json.Unmarshal(b, &a); err != nil {
			return err
		}
		switch a.Status {
		case "valid":
			return nil
		case "invalid":
			for _, x := range a.Challenges {
				if x.Error != nil {
					return fmt.Errorf("acme: validation failed: %w", x.Error)
				}
			}
			return errors.New("acme: validation failed")
		}
	}
}
