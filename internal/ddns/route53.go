// SPDX-License-Identifier: GPL-2.0-only

// Package ddns holds the dynamic DNS provider clients (Q-DNS-11, R-DNS-26): each keeps one A record at an address. No secret is logged or
// returned in an error.
package ddns

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Route53Endpoint is the AWS Route53 API (a global service, signed for us-east-1).
const Route53Endpoint = "https://route53.amazonaws.com"

// Creds are an AWS access key.
type Creds struct{ KeyID, Secret string }

// ParseAWSCreds reads the secret file's content: either one line ACCESS_KEY_ID:SECRET_ACCESS_KEY, or the AWS credentials file form
// (aws_access_key_id = ..., aws_secret_access_key = ..., the first of each; [profile] lines and # comments are skipped).
func ParseAWSCreds(content string) (Creds, error) {
	var c Creds
	kv := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			kv = true
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
			if k == "aws_access_key_id" && c.KeyID == "" {
				c.KeyID = v
			}
			if k == "aws_secret_access_key" && c.Secret == "" {
				c.Secret = v
			}
			continue
		}
		if !kv && c.KeyID == "" {
			c.KeyID, c.Secret, _ = strings.Cut(line, ":")
			c.KeyID, c.Secret = strings.TrimSpace(c.KeyID), strings.TrimSpace(c.Secret)
		}
	}
	if c.KeyID == "" || c.Secret == "" {
		return Creds{}, errors.New("no AWS access key in it: one line ACCESS_KEY_ID:SECRET_ACCESS_KEY, or aws_access_key_id = ... and aws_secret_access_key = ... lines")
	}
	return c, nil
}

// Route53 is the client. Endpoint and HTTP are replaced by tests; Now is the signing clock.
type Route53 struct {
	Endpoint string
	HTTP     *http.Client
	Now      func() time.Time
}

// NewRoute53 is the client of the real API: 20 s timeout, the system trust store, redirects never followed (SR-002: the signature must not travel).
func NewRoute53() *Route53 {
	return &Route53{Endpoint: Route53Endpoint, Now: time.Now, HTTP: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// awsError is Route53's error document (ErrorResponse, or InvalidChangeBatch with Messages).
type awsError struct {
	Code     string   `xml:"Error>Code"`
	Message  string   `xml:"Error>Message"`
	Messages []string `xml:"Messages>Message"`
}

func (r *Route53) do(ctx context.Context, cr Creds, method, path string, q url.Values, body []byte) ([]byte, error) {
	u := r.Endpoint + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dmzd")
	if body != nil {
		req.Header.Set("Content-Type", "text/xml")
	}
	Sign(req, body, cr.KeyID, cr.Secret, "us-east-1", "route53", r.Now())
	resp, err := r.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("cannot reach Route53: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e awsError
		if xml.Unmarshal(b, &e) == nil && (e.Code != "" || len(e.Messages) > 0) {
			msg := e.Message
			if len(e.Messages) > 0 {
				msg = strings.Join(e.Messages, "; ")
			}
			if e.Code == "" {
				e.Code = "InvalidChangeBatch"
			}
			return nil, fmt.Errorf("Route53 answered HTTP %d %s: %s", resp.StatusCode, e.Code, msg)
		}
		return nil, fmt.Errorf("Route53 answered HTTP %d", resp.StatusCode)
	}
	return b, nil
}

// FindZone is the id of the public hosted zone that holds name: the longest of name's suffixes (at least two labels) that is a zone of the account
// (ListHostedZonesByName; the key needs route53:ListHostedZonesByName).
func (r *Route53) FindZone(ctx context.Context, cr Creds, name string) (string, error) {
	labels := strings.Split(strings.TrimPrefix(strings.TrimSuffix(name, "."), "*."), ".") // a wildcard record lives in its parent's zone (report-67)
	for i := 0; i+2 <= len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		b, err := r.do(ctx, cr, "GET", "/2013-04-01/hostedzonesbyname", url.Values{"dnsname": {suffix}, "maxitems": {"10"}}, nil)
		if err != nil && strings.Contains(err.Error(), " AccessDenied:") { // report-75: a key scoped to its zone may not list zones
			return "", fmt.Errorf("%v; this key may not look the zone up: set the hosted zone id as `zone` (dmzctl ddns remove %s, then dmzctl ddns add %s --provider route53 --zone <id>)", err, name, name)
		}
		if err != nil {
			return "", err
		}
		var res struct {
			Zones []struct {
				ID      string `xml:"Id"`
				Name    string `xml:"Name"`
				Private bool   `xml:"Config>PrivateZone"`
			} `xml:"HostedZones>HostedZone"`
		}
		if err := xml.Unmarshal(b, &res); err != nil {
			return "", fmt.Errorf("Route53's zone list cannot be read: %v", err)
		}
		for _, z := range res.Zones {
			if strings.EqualFold(strings.TrimSuffix(z.Name, "."), suffix) && !z.Private {
				return strings.TrimPrefix(z.ID, "/hostedzone/"), nil
			}
		}
	}
	return "", fmt.Errorf("no public Route53 hosted zone of this account holds %s: set its id as `zone`", name)
}

// changeRequest is the UPSERT of one A record.
func changeRequest(name, ip string, ttl int) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Comment>dmzd dynamic DNS</Comment><Changes><Change><Action>UPSERT</Action><ResourceRecordSet><Name>`)
	xml.EscapeText(&b, []byte(strings.TrimSuffix(name, ".")+"."))
	b.WriteString(`</Name><Type>A</Type><TTL>` + strconv.Itoa(ttl) + `</TTL><ResourceRecords><ResourceRecord><Value>`)
	xml.EscapeText(&b, []byte(ip))
	b.WriteString(`</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>`)
	return b.Bytes()
}

// Upsert sets the A record name to ip in the zone (ChangeResourceRecordSets, UPSERT; the key needs route53:ChangeResourceRecordSets) and returns
// Route53's answer as "<status> <change id>", for example "PENDING C2682N5HXP0BZ4".
func (r *Route53) Upsert(ctx context.Context, cr Creds, zone, name, ip string, ttl int) (string, error) {
	b, err := r.do(ctx, cr, "POST", "/2013-04-01/hostedzone/"+url.PathEscape(zone)+"/rrset", nil, changeRequest(name, ip, ttl))
	if err != nil {
		return "", err
	}
	var res struct {
		ID     string `xml:"ChangeInfo>Id"`
		Status string `xml:"ChangeInfo>Status"`
	}
	if err := xml.Unmarshal(b, &res); err != nil || res.Status == "" {
		return "", errors.New("Route53's answer cannot be read")
	}
	return res.Status + " " + strings.TrimPrefix(res.ID, "/change/"), nil
}
