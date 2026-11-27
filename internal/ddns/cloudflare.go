// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CloudflareEndpoint is the Cloudflare API v4.
const CloudflareEndpoint = "https://api.cloudflare.com/client/v4"

// ParseToken is the secret file's first non-empty line: a Cloudflare API token.
func ParseToken(content string) (string, error) {
	for _, line := range strings.Split(content, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			if strings.ContainsAny(t, " \t") {
				return "", errors.New("the first line is not an API token (it has spaces)")
			}
			return t, nil
		}
	}
	return "", errors.New("no API token in it")
}

// Cloudflare is the client. Endpoint and HTTP are replaced by tests.
type Cloudflare struct {
	Endpoint string
	HTTP     *http.Client
}

// NewCloudflare is the client of the real API: 20 s timeout, the system trust store, redirects never followed (SR-002: the token must not travel).
func NewCloudflare() *Cloudflare {
	return &Cloudflare{Endpoint: CloudflareEndpoint, HTTP: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (c *Cloudflare) do(ctx context.Context, token, method, path string, q url.Values, body any, out any) error {
	u := c.Endpoint + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "dmzd")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("cannot reach Cloudflare: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env cfEnvelope
	jerr := json.Unmarshal(b, &env)
	if resp.StatusCode/100 != 2 || jerr != nil || !env.Success {
		if jerr == nil && len(env.Errors) > 0 {
			var msgs []string
			for _, e := range env.Errors {
				msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
			}
			return fmt.Errorf("Cloudflare answered HTTP %d: %s", resp.StatusCode, strings.Join(msgs, "; "))
		}
		return fmt.Errorf("Cloudflare answered HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return errors.New("the answer from Cloudflare cannot be read")
		}
	}
	return nil
}

// FindZone is the id of the zone that holds name: the longest of name's suffixes (at least two labels) that is a zone the token can read
// (GET /zones?name=; the token needs Zone:Read).
func (c *Cloudflare) FindZone(ctx context.Context, token, name string) (string, error) {
	labels := strings.Split(strings.TrimPrefix(strings.TrimSuffix(name, "."), "*."), ".") // a wildcard record lives in its parent's zone (report-67)
	for i := 0; i+2 <= len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		var zones []struct{ ID, Name string }
		if err := c.do(ctx, token, "GET", "/zones", url.Values{"name": {suffix}}, nil, &zones); err != nil {
			return "", err
		}
		for _, z := range zones {
			if strings.EqualFold(z.Name, suffix) && z.ID != "" {
				return z.ID, nil
			}
		}
	}
	return "", fmt.Errorf("no Cloudflare zone this token can read holds %s: set its id as `zone`, or give the token Zone:Read", name)
}

type cfRecord struct {
	ID      string `json:"id"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// Upsert keeps the A record name at ip in the zone: an existing record gets only its content and ttl changed (PATCH; its proxied setting stays), a
// missing one is created (POST, not proxied), one already right is left alone. The answer is "updated <id>", "created <id>" or "already <ip>". Two
// or more A records of the name are refused: which one to keep is the admin's choice.
func (c *Cloudflare) Upsert(ctx context.Context, token, zone, name, ip string, ttl int) (string, error) {
	name = strings.TrimSuffix(name, ".")
	base := "/zones/" + url.PathEscape(zone) + "/dns_records"
	var recs []cfRecord
	if err := c.do(ctx, token, "GET", base, url.Values{"type": {"A"}, "name": {name}}, nil, &recs); err != nil {
		return "", err
	}
	switch len(recs) {
	case 0:
		var r cfRecord
		if err := c.do(ctx, token, "POST", base, nil, map[string]any{"type": "A", "name": name, "content": ip, "ttl": ttl, "proxied": false}, &r); err != nil {
			return "", err
		}
		return "created " + r.ID, nil
	case 1:
		if recs[0].Content == ip && recs[0].TTL == ttl {
			return "already " + ip, nil
		}
		var r cfRecord
		if err := c.do(ctx, token, "PATCH", base+"/"+url.PathEscape(recs[0].ID), nil, map[string]any{"content": ip, "ttl": ttl}, &r); err != nil {
			return "", err
		}
		return "updated " + recs[0].ID, nil
	}
	return "", fmt.Errorf("%d A records hold %s in the zone: delete all but one in Cloudflare", len(recs), name)
}
