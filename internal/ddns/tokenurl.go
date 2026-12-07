// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// The token-in-the-URL providers (R-DNS-33): one GET whose query or path carries the provider's token, the answer judged per provider. The token
// is read from the secret file, put only in that request, and never in a result or an error (the transport error drops the URL, send()).

// urlProvider is one such provider: build makes the request URL from the endpoint, and judge turns the answer into a result or an error.
type urlProvider struct {
	base
	build func(base string, r Request, tok string) (string, error)
	judge func(code int, body []byte, r Request) (string, error)
}

func (p *urlProvider) Update(ctx context.Context, r Request) (string, error) {
	tok, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	u, err := p.build(p.Base, r, tok)
	if err != nil {
		return "", err
	}
	code, body, err := p.send(ctx, "GET", u, nil, nil)
	if err != nil {
		return "", err
	}
	return p.judge(code, body, r)
}

func (p *urlProvider) fail(code int, body []byte) error {
	if code/100 != 2 {
		return p.httpError(code, body)
	}
	return fmt.Errorf("%s answered %q", p.Label, snippet(body))
}

func newURLProvider(label, endpoint string, b func(string, Request, string) (string, error), j func(*urlProvider, int, []byte, Request) (string, error)) *urlProvider {
	p := &urlProvider{base: newBase(label, endpoint), build: b}
	p.judge = func(code int, body []byte, r Request) (string, error) { return j(p, code, body, r) }
	return p
}

// firstLabels is name without the suffix (the provider's domain): "home" for home.duckdns.org.
func firstLabels(name, suffix string) (string, error) {
	if !strings.HasSuffix(name, suffix) || len(name) == len(suffix) {
		return "", fmt.Errorf("%s is not a name under %s", name, strings.TrimPrefix(suffix, "."))
	}
	return strings.TrimSuffix(name, suffix), nil
}

func newDuckDNS() Client {
	return newURLProvider("DuckDNS", "https://www.duckdns.org",
		func(b string, r Request, tok string) (string, error) {
			sub, err := firstLabels(r.Name, ".duckdns.org")
			if err != nil {
				return "", err
			}
			return b + "/update?" + url.Values{"domains": {sub}, "token": {tok}, "ip": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			switch strings.TrimSpace(string(body)) {
			case "OK":
				return "OK " + r.IP, nil
			case "KO":
				return "", fmt.Errorf("DuckDNS answered KO: the token or the name is wrong")
			}
			return "", p.fail(code, body)
		})
}

func newFreeDNS() Client {
	return newURLProvider("FreeDNS", "https://sync.afraid.org",
		func(b string, r Request, tok string) (string, error) {
			return b + "/u/" + url.PathEscape(tok) + "/?" + url.Values{"address": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			t := strings.TrimSpace(string(body))
			switch {
			case strings.HasPrefix(t, "Updated"):
				return "updated " + r.IP, nil
			case strings.HasPrefix(t, "ERROR") && strings.Contains(t, "has not changed"):
				return "already " + r.IP, nil
			case strings.HasPrefix(t, "ERROR"):
				return "", fmt.Errorf("FreeDNS answered: %s", snippet(body))
			}
			return "", p.fail(code, body)
		})
}

func newFreeMyIP() Client {
	return newURLProvider("freemyip", "https://freemyip.com",
		func(b string, r Request, tok string) (string, error) {
			return b + "/update?" + url.Values{"token": {tok}, "domain": {r.Name}, "myip": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			switch t := strings.TrimSpace(string(body)); {
			case strings.HasPrefix(t, "OK"):
				return "OK " + r.IP, nil
			case strings.HasPrefix(t, "ERROR"):
				return "", fmt.Errorf("freemyip answered %s", snippet(body))
			}
			return "", p.fail(code, body)
		})
}

var namecheapErr = regexp.MustCompile(`<Err1>([^<]*)</Err1>`)

func newNamecheap() Client {
	return newURLProvider("Namecheap", "https://dynamicdns.park-your-domain.com",
		func(b string, r Request, tok string) (string, error) {
			host, err := relName(r.Name, r.Zone)
			if err != nil {
				return "", err
			}
			return b + "/update?" + url.Values{"host": {host}, "domain": {r.Zone}, "password": {tok}, "ip": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			t := string(body)
			switch {
			case strings.Contains(t, "<ErrCount>0</ErrCount>"):
				return "updated " + r.IP, nil
			case strings.Contains(t, "<ErrCount>"):
				if m := namecheapErr.FindStringSubmatch(t); m != nil {
					return "", fmt.Errorf("%s answered: %s", p.Label, snippet([]byte(m[1])))
				}
				return "", fmt.Errorf("%s reported an error", p.Label)
			}
			return "", p.fail(code, body)
		})
}

func newDNSExit() Client {
	return newURLProvider("DNSExit", "https://api.dnsexit.com",
		func(b string, r Request, tok string) (string, error) {
			return b + "/dns/ud/?" + url.Values{"apikey": {tok}, "host": {r.Name}, "ip": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			var a struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			if code/100 != 2 || json.Unmarshal(body, &a) != nil {
				return "", p.fail(code, body)
			}
			if a.Code != 0 {
				return "", fmt.Errorf("DNSExit answered %d: %s", a.Code, snippet([]byte(a.Message)))
			}
			return "updated " + r.IP, nil
		})
}

func newNjalla() Client {
	return newURLProvider("Njalla", "https://njal.la",
		func(b string, r Request, tok string) (string, error) {
			return b + "/update/?" + url.Values{"h": {r.Name}, "k": {tok}, "a": {r.IP}}.Encode(), nil
		},
		func(p *urlProvider, code int, body []byte, r Request) (string, error) {
			var a struct {
				Status  int    `json:"status"`
				Message string `json:"message"`
			}
			if code/100 != 2 || json.Unmarshal(body, &a) != nil {
				return "", p.fail(code, body)
			}
			if a.Status != 200 {
				return "", fmt.Errorf("%s answered %d: %s", p.Label, a.Status, snippet([]byte(a.Message)))
			}
			return snippet([]byte(a.Message)) + " " + r.IP, nil
		})
}

func init() {
	register(&Spec{Name: "duckdns", Label: "DuckDNS", Family: "url", NameSuffix: ".duckdns.org", Secret: "the account token",
		API: "DuckDNS update URL (GET https://www.duckdns.org/update?domains=&token=&ip=; answer OK or KO)", New: newDuckDNS})
	register(&Spec{Name: "freedns", Label: "FreeDNS", Family: "url", Secret: "the update token of the record (the part after /u/ in its direct URL)",
		API: "FreeDNS (afraid.org) v2 update URL (GET https://sync.afraid.org/u/<token>/?address=)", New: newFreeDNS})
	register(&Spec{Name: "freemyip", Label: "freemyip", Family: "url", NameSuffix: ".freemyip.com", Secret: "the token",
		API: "freemyip update URL (GET https://freemyip.com/update?token=&domain=&myip=; answer OK or ERROR)", New: newFreeMyIP})
	register(&Spec{Name: "namecheap", Label: "Namecheap", Family: "url", Zone: ZoneRequired, ZoneHelp: "the domain registered at Namecheap, for example example.com",
		Secret: "the Dynamic DNS Password of the domain (Advanced DNS)",
		API:    "Namecheap Dynamic DNS update (GET https://dynamicdns.park-your-domain.com/update?host=&domain=&password=&ip=; XML answer)", New: newNamecheap})
	register(&Spec{Name: "dnsexit2", Label: "DNSExit", Family: "url", Secret: "the API key",
		API: "DNSExit IP update URL (GET https://api.dnsexit.com/dns/ud/?apikey=&host=&ip=; JSON answer with code 0)", New: newDNSExit})
	register(&Spec{Name: "njalla", Label: "Njalla", Family: "url", Secret: "the record's update key",
		API: "Njalla dynamic update (GET https://njal.la/update/?h=&k=&a=; JSON answer with status 200)", New: newNjalla})
}
