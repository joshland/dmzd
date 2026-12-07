// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// The dyndns2 family and the custom URL (R-DNS-32).

// Dyndns2Servers is the host of each OPNsense DynDNS service id that speaks dyndns2 (`GET /nic/update`, basic auth), for the migrator and the
// docs. Each host is the one the provider documents for its dyndns2 interface; none is checked live (R-DNS-32). A service that is not here is not
// dyndns2 as far as dmzd knows (its own API or an address in the path): use the custom URL provider.
var Dyndns2Servers = map[string]string{
	"dyndns2":       "members.dyndns.org",
	"dns-o-matic":   "updates.dnsomatic.com",
	"noip":          "dynupdate.no-ip.com",
	"dynu":          "api.dynu.com",
	"ovh":           "www.ovh.com",
	"nsupdatev4":    "ipv4.nsupdate.info",
	"spdyn":         "update.spdyn.de",
	"strato":        "dyndns.strato.com",
	"loopia":        "dyndns.loopia.se",
	"he-net":        "dyn.dns.he.net",
	"googledomains": "domains.google.com",
	"inwx":          "dyndns.inwx.com",
	"changeip":      "nic.changeip.com",
}

var serverRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)

func checkServerHost(opt map[string]string) string {
	if s := opt["server"]; !serverRe.MatchString(s) || strings.Contains(s, "..") {
		return "server must be a host name (optionally :port), without https:// or a path, for example members.dyndns.org"
	}
	return ""
}

// DynDNS2 is the dyndns2 client: GET https://<server>/nic/update?hostname=<name>&myip=<ip> with basic auth.
type DynDNS2 struct{ base }

func newDynDNS2() *DynDNS2 { return &DynDNS2{newBase("the dyndns2 server", "")} }

var dyndns2Answers = map[string]string{
	"badauth":  "the user name or password is wrong",
	"!donator": "the account may not use this feature",
	"notfqdn":  "the name is not a fully qualified name",
	"nohost":   "the name does not exist in this account",
	"numhost":  "too many names in the update",
	"abuse":    "the account is blocked for abuse",
	"badagent": "the server refuses this client",
	"dnserr":   "the server has a DNS error",
	"911":      "the server has a problem; try again later",
	"badsys":   "the update system is wrong",
	"nochg":    "",
	"good":     "",
}

// Update sends one update. The secret file's first line is `user:password`. good and nochg are success; every other answer is the provider's code.
func (c *DynDNS2) Update(ctx context.Context, r Request) (string, error) {
	cred, err := secretParts(r.Secret, ":", 2, "user:password")
	if err != nil {
		return "", err
	}
	base := c.Base
	if base == "" {
		base = "https://" + r.Opt["server"]
	}
	q := url.Values{"hostname": {r.Name}, "myip": {r.IP}}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cred[0]+":"+cred[1]))
	c.Label = r.Opt["server"]
	if c.Label == "" {
		c.Label = "the dyndns2 server"
	}
	code, body, err := c.send(ctx, "GET", base+"/nic/update?"+q.Encode(), map[string]string{"Authorization": auth}, nil)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(body)), "\n", 2)[0])
	word := strings.Fields(text + " ")[0]
	switch word {
	case "good", "nochg":
		return text, nil
	}
	if code == 401 {
		word = "badauth"
	}
	if why, known := dyndns2Answers[word]; known && word != "" {
		return "", fmt.Errorf("%s answered %s: %s", c.Label, word, why)
	}
	if code/100 != 2 {
		return "", c.httpError(code, body)
	}
	return "", fmt.Errorf("%s answered %q", c.Label, snippet([]byte(text)))
}

func init() {
	register(&Spec{Name: "dyndns2", Label: "dyndns2", Family: "dyndns2", Zone: ZoneNone,
		Options: []Opt{{Key: "server", Required: true, Help: "the provider's dyndns2 host, for example members.dyndns.org"}},
		Secret:  "user:password", API: "dyndns2 protocol: GET /nic/update?hostname=&myip=, HTTP basic auth (DynDNS Remote Access Update API)",
		Check: checkServerHost, New: func() Client { return newDynDNS2() }})
}

// Custom is the custom URL client: one request to an https URL with the name, address and secret put in (R-DNS-32).
type Custom struct{ base }

func newCustom() *Custom { return &Custom{newBase("the update URL", "")} }

var placeholderRe = regexp.MustCompile(`\{([a-z]*)\}`)

var customPlaceholders = map[string]bool{"ip": true, "name": true, "ttl": true, "secret": true, "user": true, "password": true}

// CheckCustom says what is wrong with the options of a `custom` entry, "" when they are fine: an https URL without credentials in front of the
// host and without a placeholder in the host part, a method, and only the placeholders {ip} {name} {ttl} {secret} {user} {password}.
func CheckCustom(opt map[string]string) string {
	raw := opt["url"]
	u, err := url.Parse(strings.NewReplacer("{", "x", "}", "x").Replace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "url must be an https:// URL with a host"
	}
	if u.User != nil {
		return "url must not hold credentials before the host: put {secret} (or {user} and {password}) in the path or query"
	}
	if rest := raw[len("https://"):]; strings.ContainsAny(rest[:strings.IndexAny(rest+"/", "/?#")], "{}") {
		return "url: no placeholder in the host part"
	}
	for _, s := range []string{raw, opt["body"]} {
		for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
			if !customPlaceholders[m[1]] {
				return "unknown placeholder {" + m[1] + "} (the placeholders are {ip} {name} {ttl} {secret} {user} {password})"
			}
		}
	}
	switch m := opt["method"]; m {
	case "", "GET", "POST", "PUT":
	default:
		return "method must be GET, POST or PUT"
	}
	if (opt["method"] == "" || opt["method"] == "GET") && opt["body"] != "" {
		return "body is not sent with GET"
	}
	return ""
}

// Update sends the request; the answer is good when its status is 2xx. Neither the URL nor the answer's body is put in the result: both may hold the secret.
func (c *Custom) Update(ctx context.Context, r Request) (string, error) {
	vals := map[string]string{"ip": r.IP, "name": r.Name, "ttl": fmt.Sprint(r.TTL)}
	if strings.Contains(r.Opt["url"]+r.Opt["body"], "{secret}") {
		t := firstLine(r.Secret)
		if t == "" {
			return "", fmt.Errorf("the secret file is empty")
		}
		vals["secret"] = t
	}
	if strings.Contains(r.Opt["url"]+r.Opt["body"], "{user}") || strings.Contains(r.Opt["url"]+r.Opt["body"], "{password}") {
		cred, err := secretParts(r.Secret, ":", 2, "user:password")
		if err != nil {
			return "", err
		}
		vals["user"], vals["password"] = cred[0], cred[1]
	}
	fill := func(s string, escape bool) string {
		return placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
			v := vals[m[1:len(m)-1]]
			if escape {
				return url.QueryEscape(v)
			}
			return v
		})
	}
	method := r.Opt["method"]
	if method == "" {
		method = "GET"
	}
	var body []byte
	hdr := map[string]string{}
	if method != "GET" {
		body = []byte(fill(r.Opt["body"], false))
		ct := r.Opt["content_type"]
		if ct == "" {
			ct = "application/x-www-form-urlencoded"
		}
		hdr["Content-Type"] = ct
	}
	code, _, err := c.send(ctx, method, fill(r.Opt["url"], true), hdr, body)
	if err != nil {
		return "", err
	}
	if code/100 != 2 {
		return "", fmt.Errorf("the update URL answered HTTP %d", code)
	}
	return fmt.Sprintf("HTTP %d", code), nil
}

func init() {
	register(&Spec{Name: "custom", Label: "custom URL", Family: "dyndns2", Zone: ZoneNone,
		Options: []Opt{{Key: "url", Required: true, Help: "an https URL; {ip} {name} {ttl} {secret} {user} {password} are replaced (query-escaped in the URL)"},
			{Key: "method", Help: "GET (default), POST or PUT"}, {Key: "body", Help: "the request body for POST or PUT, the same placeholders (not escaped)"},
			{Key: "content_type", Help: "the body's Content-Type (default application/x-www-form-urlencoded)"}},
		Secret: "the value for {secret} (one line), or user:password for {user} and {password}", API: "a URL the admin takes from the provider's documentation; success is an HTTP 2xx",
		Check: CheckCustom, New: func() Client { return newCustom() }})
}
