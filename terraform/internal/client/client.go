// SPDX-License-Identifier: GPL-2.0-only

// Package client is the dmzd management API as the Terraform provider uses it: a bearer token over TLS (the certificate pinned by its SHA-256), or the
// root-only unix socket.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one dmzd.
type Client struct {
	Base  string // https://host:port, or http://dmzd for a unix socket
	Token string
	HTTP  *http.Client
}

// New builds a client. endpoint is https://host:port (token required, certSHA256 pins the self-signed certificate) or unix:///path/to/dmzd.sock.
func New(endpoint, token, certSHA256 string) (*Client, error) {
	if path, ok := strings.CutPrefix(endpoint, "unix://"); ok {
		return &Client{Base: "http://dmzd", HTTP: &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			}}}}, nil
	}
	if !strings.HasPrefix(endpoint, "https://") {
		return nil, fmt.Errorf("endpoint %q: use https://host:port or unix:///path", endpoint)
	}
	if token == "" {
		return nil, errors.New("a token is required for a network endpoint")
	}
	return NewWithCA(endpoint, token, certSHA256, nil)
}

// NewWithCA is New with the pair CA (R-API-22, Q-SEC-6): caPEM, when given, is the CA certificate of an HA pair; a certificate it issued for the
// endpoint's host is accepted without the pin (a renewed certificate, the other node, the VIP), and cert_sha256 may then be empty; else the pin decides.
func NewWithCA(endpoint, token, certSHA256 string, caPEM []byte) (*Client, error) {
	if path, ok := strings.CutPrefix(endpoint, "unix://"); ok {
		return New("unix://"+path, token, certSHA256)
	}
	if !strings.HasPrefix(endpoint, "https://") {
		return nil, fmt.Errorf("endpoint %q: use https://host:port or unix:///path", endpoint)
	}
	if token == "" {
		return nil, errors.New("a token is required for a network endpoint")
	}
	var pool *x509.CertPool
	if len(caPEM) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("ca_file holds no PEM certificate")
		}
	}
	pin := strings.ToLower(certSHA256)
	if pin == "" && pool == nil {
		return nil, errors.New("cert_sha256 is required: dmzd's certificate is self-signed, pin it (or give ca_file, the pair CA of an HA pair)")
	}
	host := ""
	if u, err := url.Parse(endpoint); err == nil {
		host = u.Hostname()
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, //nolint:gosec // checked against the pair CA or the pin below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			if pool != nil {
				if leaf, err := x509.ParseCertificate(raw[0]); err == nil {
					if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
						return nil
					}
				}
			}
			sum := sha256.Sum256(raw[0])
			if pin == "" || hex.EncodeToString(sum[:]) != pin {
				if pool != nil {
					return fmt.Errorf("the server's certificate (sha256 %x) is neither issued by the pair CA (ca_file) for %s nor the pinned one", sum, host)
				}
				return fmt.Errorf("the server's certificate (sha256 %x) is not the pinned one", sum)
			}
			return nil
		}}}
	return &Client{Base: strings.TrimRight(endpoint, "/"), Token: token, HTTP: &http.Client{Timeout: 10 * time.Minute, Transport: tr}}, nil
}

// Error is an API error answer.
type Error struct {
	Status int
	Msg    string
	Errors []string
}

func (e *Error) Error() string {
	if len(e.Errors) > 0 {
		return fmt.Sprintf("%s (%d): %s", e.Msg, e.Status, strings.Join(e.Errors, "; "))
	}
	return fmt.Sprintf("%s (%d)", e.Msg, e.Status)
}

func (c *Client) do(ctx context.Context, method, path string, in any, rawBody string, out any) ([]byte, error) {
	var rd io.Reader
	switch {
	case in != nil:
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	case rawBody != "":
		rd = strings.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error  string   `json:"error"`
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return nil, &Error{Status: resp.StatusCode, Msg: e.Error, Errors: e.Errors}
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// Version is dmzd's version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct{ Version string }
	_, err := c.do(ctx, "GET", "/v1/version", nil, "", &v)
	return v.Version, err
}

// Config is the document on the box.
func (c *Client) Config(ctx context.Context) (string, error) {
	b, err := c.do(ctx, "GET", "/v1/config", nil, "", nil)
	return string(b), err
}

// Validate returns the validation errors of a document (none: valid).
func (c *Client) Validate(ctx context.Context, doc string) ([]string, error) {
	var r struct {
		Valid  bool     `json:"valid"`
		Errors []string `json:"errors"`
	}
	_, err := c.do(ctx, "POST", "/v1/validate", nil, doc, &r)
	return r.Errors, err
}

// Plan is the change plan of a document.
type Plan struct {
	Hash    string   `json:"hash"`
	Error   string   `json:"error"`
	Effects []string `json:"effects"`
}

// PlanOf plans a document.
func (c *Client) PlanOf(ctx context.Context, doc string) (*Plan, error) {
	var p Plan
	_, err := c.do(ctx, "POST", "/v1/plan", nil, doc, &p)
	return &p, err
}

// ApplyRequest is the body of POST /v1/apply.
type ApplyRequest struct {
	Document      string `json:"document"`
	Hash          string `json:"hash,omitempty"`
	WindowMinutes int    `json:"window_minutes,omitempty"`
	Save          bool   `json:"save"`
	ManagedBy     string `json:"managed_by,omitempty"` // "terraform": the box marks itself Terraform-managed after a successful apply (R-CLI-57)
}

// Apply applies a document and returns the id of the pending apply.
func (c *Client) Apply(ctx context.Context, r ApplyRequest) (string, error) {
	var out struct {
		Pending *struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	if _, err := c.do(ctx, "POST", "/v1/apply", r, "", &out); err != nil {
		return "", err
	}
	if out.Pending == nil {
		return "", errors.New("the apply returned no pending id to confirm")
	}
	return out.Pending.ID, nil
}

// Confirm keeps the applied configuration.
func (c *Client) Confirm(ctx context.Context, id string) error {
	_, err := c.do(ctx, "POST", "/v1/confirm", map[string]string{"id": id}, "", nil)
	return err
}

// Rollback undoes the pending apply.
func (c *Client) Rollback(ctx context.Context) error {
	_, err := c.do(ctx, "POST", "/v1/rollback", nil, "", nil)
	return err
}

// SecretState is the presence of a secret on the box (GET /v1/secrets/KEY): whether a value was supplied, never the value.
type SecretState struct {
	Key       string `json:"key"`
	Path      string `json:"path"`
	Set       bool   `json:"set"`
	Status    string `json:"status"`
	SizeClass string `json:"size_class"`
	MTime     string `json:"mtime"`
}

// PutSecret writes the value of a secret (PUT /v1/secrets/KEY, admin scope, Q-SEC-4). The value is sent once and never kept; an error carries the box's error
// text only.
func (c *Client) PutSecret(ctx context.Context, key, value string, force bool) (*SecretState, error) {
	var st SecretState
	if _, err := c.do(ctx, "PUT", "/v1/secrets/"+url.PathEscape(key), map[string]any{"value": value, "force": force}, "", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Secret is the presence of one secret (GET /v1/secrets/KEY).
func (c *Client) Secret(ctx context.Context, key string) (*SecretState, error) {
	var st SecretState
	if _, err := c.do(ctx, "GET", "/v1/secrets/"+url.PathEscape(key), nil, "", &st); err != nil {
		return nil, err
	}
	return &st, nil
}
