// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The provider interface of every DynDNS family beyond Route53 and Cloudflare (R-DNS-32): one entry form, one Request, one Client per provider, and
// a Spec that says what the entry must hold (the validator and the docs read it). The secret is the whole secret file; it is parsed by the provider,
// sent only to the provider and never put in a message (R-SEC-41).

// Request is one update: keep Name (an A record) at IP.
type Request struct {
	Name   string            // lower case, no trailing dot; a wildcard record starts with "*."
	IP     string            // the WAN IPv4 address
	TTL    int               // seconds
	Zone   string            // the entry's `zone` ("" when the provider has none)
	Secret string            // the content of the secret file
	Opt    map[string]string // the entry's `options`
}

// Client updates one name at one provider. The result is a short word for the output ("good 192.0.2.1", "updated 42", "already 192.0.2.1").
type Client interface {
	Update(ctx context.Context, r Request) (string, error)
}

// ZoneRule says how a provider uses the entry's `zone`.
type ZoneRule int

const (
	ZoneNone     ZoneRule = iota // not used: a `zone` key is refused
	ZoneRequired                 // required (for most REST APIs the domain name)
	ZoneOptional                 // optional (the provider's zone id, else looked up from the name)
)

// Opt is one key of an entry's `options` mapping.
type Opt struct {
	Key      string
	Required bool
	Help     string
	// Placeholder is the value the migrator writes when the export does not carry it, one that validates and is plainly to be replaced (default: the key in upper case).
	Placeholder string
}

// Spec is the contract of one provider: what an entry holds, what the secret file holds, and which API it was built against.
type Spec struct {
	Name       string
	Label      string   // the provider's name in messages
	Family     string   // "dyndns2", "url", "rest" or "rfc2136" (docs/dev/design/ddns-providers.md)
	Zone       ZoneRule // how `zone` is used
	ZoneHelp   string   // what `zone` is, for a refusal
	ZoneRe     *regexp.Regexp
	Options    []Opt
	TTLMin     int    // the lowest TTL the provider takes (0: 30)
	NameSuffix string // the name must end in this (".duckdns.org")
	Secret     string // what the secret file holds, one line
	API        string // the API and version this client was built against
	Proven     bool   // checked against the live service (none is yet)
	// Check is a provider-specific check of the options, "" when they are fine.
	Check func(opt map[string]string) string
	New   func() Client
}

var registry = map[string]*Spec{}

func register(s *Spec) *Spec { registry[s.Name] = s; return s }

// Lookup is the spec of a provider built on this interface (Route53 and Cloudflare are not in it: they have their own clients).
func Lookup(name string) (*Spec, bool) { s, ok := registry[name]; return s, ok }

// Providers is every provider name an entry may use: Route53, Cloudflare and the registered ones, sorted.
func Providers() []string {
	out := []string{"route53", "cloudflare"}
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// NewClient is the client of a registered provider; tests replace it.
var NewClient = func(provider string) (Client, error) {
	s, ok := registry[provider]
	if !ok {
		return nil, fmt.Errorf("provider %s is not built", provider)
	}
	return s.New(), nil
}

// TTLMinOrDefault is the lowest TTL the provider takes.
func (s *Spec) TTLMinOrDefault() int {
	if s.TTLMin > 0 {
		return s.TTLMin
	}
	return 30
}

// base is what every HTTP client shares: the endpoint (replaced by tests) and a client that never follows a redirect (SR-002).
type base struct {
	Base  string
	HTTP  *http.Client
	Label string
}

func newBase(label, endpoint string) base {
	return base{Base: endpoint, Label: label, HTTP: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// send does one request. The error of the transport never carries the URL (a token may be in it).
func (b *base) send(ctx context.Context, method, u string, hdr map[string]string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, errors.New("the request cannot be made")
	}
	req.Header.Set("User-Agent", "dmzd")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, fmt.Errorf("cannot reach %s: %v", b.Label, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, nil
}

// httpError is "<Label> answered HTTP <code>: <what the provider said>" (a short, single-line piece of the body, control characters dropped).
func (b *base) httpError(code int, body []byte) error {
	if s := snippet(body); s != "" {
		return fmt.Errorf("%s answered HTTP %d: %s", b.Label, code, s)
	}
	return fmt.Errorf("%s answered HTTP %d", b.Label, code)
}

func snippet(b []byte) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(string(b)) {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			sb.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
		default:
			sb.WriteRune(r)
		}
		if sb.Len() >= 160 {
			break
		}
	}
	return sb.String()
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return t
		}
	}
	return ""
}

// secretParts is the secret file's first line split on sep into exactly n non-empty parts; the error names the form and never repeats the content.
func secretParts(secret, sep string, n int, form string) ([]string, error) {
	ps := strings.SplitN(firstLine(secret), sep, n)
	if len(ps) != n {
		return nil, fmt.Errorf("the secret file must hold %s on one line", form)
	}
	for _, p := range ps {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("the secret file must hold %s on one line", form)
		}
	}
	return ps, nil
}

// secretToken is the secret file's first line: one token without spaces.
func secretToken(secret string) (string, error) {
	t := firstLine(secret)
	if t == "" {
		return "", errors.New("no token in the secret file")
	}
	if strings.ContainsAny(t, " \t") {
		return "", errors.New("the first line of the secret file is not a token (it has spaces)")
	}
	return t, nil
}

// relName is name relative to zone: "@" for the zone itself, else the labels before it (a wildcard keeps its "*").
func relName(name, zone string) (string, error) {
	name, zone = strings.TrimSuffix(strings.ToLower(name), "."), strings.TrimSuffix(strings.ToLower(zone), ".")
	if name == zone {
		return "@", nil
	}
	if !strings.HasSuffix(name, "."+zone) {
		return "", fmt.Errorf("%s is not inside the zone %s", name, zone)
	}
	return strings.TrimSuffix(name, "."+zone), nil
}

func esc(s string) string { return url.PathEscape(s) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
