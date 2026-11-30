// SPDX-License-Identifier: GPL-2.0-only

package mcp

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
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/remote"
)

// maxBody caps a response body (R-AI-2 bounds: 4 MiB).
const maxBody = 4 << 20

// requestTimeout bounds one API call; a plan or an apply can take a while on a busy host.
const requestTimeout = 2 * time.Minute

// APIError is a non-2xx answer of dmzd. Msg is dmzd's message (the error field, or the error list), still to be redacted.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return fmt.Sprintf("dmzd answered %d: %s", e.Status, e.Msg) }

// Client talks to the dmzd API over its unix socket, or over HTTPS with the certificate pinned by SHA-256 (the same pin as
// internal/api/sync.go). It never forwards response headers, so nothing a server echoes in a header reaches the model.
type Client struct {
	URL    string // https://host:port
	Socket string // unix socket path
	Pin    string // hex SHA-256 of the API certificate
	CAFile string // the pair CA certificate (PEM): a certificate it issued for the URL's host is accepted without the pin (R-API-22)
	Host   string // [user@]host[:port]: the API over `ssh host dmzd proxy` (Q-REMOTE-1); no token is sent
	Ident  string // ssh key file for Host
}

// NewClient returns the client of a config, or nil when no API is configured.
func NewClient(c *Config) *Client {
	if c == nil || (c.URL == "" && c.Socket == "" && c.Host == "") {
		return nil
	}
	return &Client{URL: c.URL, Socket: c.Socket, Pin: c.CertSHA256, CAFile: c.CAFile, Host: c.Host, Ident: c.Identity}
}

// caPool reads CAFile (nil when none is set or it holds no certificate: the pin alone decides then).
func (c *Client) caPool() *x509.CertPool {
	if c.CAFile == "" {
		return nil
	}
	b, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil
	}
	return p
}

func (c *Client) base() string {
	if c.Socket != "" || c.Host != "" {
		return "http://dmzd" // the host is ignored by the socket dialer
	}
	return strings.TrimSuffix(c.URL, "/")
}

func (c *Client) httpClient() *http.Client {
	if c.Host != "" {
		return (&remote.Client{Host: c.Host, Identity: c.Ident}).HTTP()
	}
	tr := &http.Transport{DisableKeepAlives: true}
	if c.Socket != "" {
		sock := c.Socket
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
	} else {
		pin := strings.ToLower(c.Pin)
		pool, host := c.caPool(), ""
		if u, err := url.Parse(c.URL); err == nil {
			host = u.Hostname()
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			// The certificate is self-signed or the pair CA's: it is checked against the pair CA (ca_file) or the pin instead of the system roots.
			InsecureSkipVerify: true, //nolint:gosec // VerifyPeerCertificate checks the pair CA and the host, else the pin
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("the API sent no certificate")
				}
				if pool != nil { // R-API-22: the pair CA and the URL's host, else the pin
					if err := pairca.VerifyPeer(raw, pin, pool, host, time.Now()); err != nil {
						return errors.New("the API certificate is neither issued by the pair CA (ca_file) for " + host + " nor the pinned one (cert_sha256)")
					}
					return nil
				}
				sum := sha256.Sum256(raw[0])
				if pin == "" || hex.EncodeToString(sum[:]) != pin {
					return errors.New("the API certificate is not the pinned one (cert_sha256)")
				}
				return nil
			},
		}
	}
	return &http.Client{Transport: tr}
}

// Do calls the API. token is sent as the bearer token when non-empty. The body of a 2xx answer is returned.
func (c *Client) Do(ctx context.Context, method, path, contentType, token string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, rd)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach dmzd: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer of dmzd: %w", err)
	}
	if len(b) > maxBody {
		return nil, errors.New("the answer of dmzd is larger than 4 MiB")
	}
	if resp.StatusCode/100 != 2 {
		return nil, &APIError{Status: resp.StatusCode, Msg: errorText(b)}
	}
	return b, nil
}

// errorText is the message of an error answer: its error field and errors list, or the first line of the body.
func errorText(b []byte) string {
	var e struct {
		Error  string   `json:"error"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(b, &e) == nil && (e.Error != "" || len(e.Errors) > 0) {
		msg := e.Error
		if len(e.Errors) > 0 {
			msg += ": " + strings.Join(e.Errors, "; ")
		}
		return msg
	}
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
