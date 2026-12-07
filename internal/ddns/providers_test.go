// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// step is one request the stub expects, in order, and its answer. The method, the request URI (path and query exactly as sent), the body and the
// named headers are compared exactly.
type step struct {
	method, uri, body string
	hdr               map[string]string
	status            int
	resp              string
}

// stubServer answers the steps in order and fails the test for a request that is not next, or for a step never asked.
func stubServer(t *testing.T, steps []step) *httptest.Server {
	t.Helper()
	i := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if i >= len(steps) {
			t.Errorf("unexpected request %d: %s %s %s", i, r.Method, r.URL.RequestURI(), b)
			w.WriteHeader(500)
			return
		}
		s := steps[i]
		i++
		if r.Method != s.method || r.URL.RequestURI() != s.uri {
			t.Errorf("request %d: got %s %s, want %s %s", i, r.Method, r.URL.RequestURI(), s.method, s.uri)
		}
		if string(b) != s.body {
			t.Errorf("request %d (%s): body\n got %s\nwant %s", i, s.uri, b, s.body)
		}
		if ua := r.Header.Get("User-Agent"); ua != "dmzd" {
			t.Errorf("request %d: User-Agent %q", i, ua)
		}
		for k, v := range s.hdr {
			if got := r.Header.Get(k); got != v {
				t.Errorf("request %d (%s): header %s = %q, want %q", i, s.uri, k, got, v)
			}
		}
		if s.status == 0 {
			s.status = 200
		}
		w.WriteHeader(s.status)
		io.WriteString(w, s.resp)
	}))
	t.Cleanup(func() {
		srv.Close()
		if i != len(steps) {
			t.Errorf("%d of %d expected requests were made", i, len(steps))
		}
	})
	return srv
}

// pointAt sends a client to the stub: its endpoint, and the stub's certificate; the client's redirect rule stays.
func pointAt(t *testing.T, c Client, srv *httptest.Server) {
	t.Helper()
	b := c.(interface{ core() *base }).core()
	b.Base = srv.URL
	b.HTTP.Transport = srv.Client().Transport
	switch x := c.(type) {
	case *azure:
		x.Login = srv.URL
	}
}

func (b *base) core() *base { return b }

const testIP = "192.0.2.7"

type provCase struct {
	name    string
	prov    string
	req     Request
	steps   []step
	want    string // the result, exactly
	wantErr string // a piece of the error; the secret must not be in it
}

func runProv(t *testing.T, cases []provCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.prov+"/"+tc.name, func(t *testing.T) {
			spec, ok := Lookup(tc.prov)
			if !ok {
				t.Fatalf("%s is not registered", tc.prov)
			}
			srv := stubServer(t, tc.steps)
			c := spec.New()
			pointAt(t, c, srv)
			switch x := c.(type) {
			case *nfsn:
				x.Now = func() time.Time { return time.Unix(1796558400, 0) }
				x.Salt = func() string { return "SALT0123" }
			case *dnsMadeEasy:
				x.Now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
			}
			tc.req.IP = testIP
			if tc.req.TTL == 0 {
				tc.req.TTL = 300
			}
			got, err := c.Update(context.Background(), tc.req)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to hold %q", err, tc.wantErr)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			if err != nil {
				for _, part := range strings.FieldsFunc(tc.req.Secret, func(r rune) bool { return r == ':' || r == ',' || r == '\n' }) {
					if len(part) >= 6 && strings.Contains(err.Error(), part) {
						t.Errorf("the error holds a part of the secret: %v", err)
					}
				}
			}
		})
	}
}

func basic(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }

// TestDyndns2_RDNS32: the dyndns2 client sends GET /nic/update with the name and address and basic auth; good and nochg are success, every other code is
// named, a 401 is badauth; a secret that is not user:password is refused before anything is sent.
func TestDyndns2_RDNS32(t *testing.T) {
	req := Request{Name: "home.example.com", Secret: "alice:s3:cret\n", Opt: map[string]string{"server": "members.dyndns.org"}}
	uri := "/nic/update?hostname=home.example.com&myip=192.0.2.7"
	h := map[string]string{"Authorization": basic("alice:s3:cret")}
	runProv(t, []provCase{
		{"good", "dyndns2", req, []step{{"GET", uri, "", h, 200, "good 192.0.2.7\n"}}, "good 192.0.2.7", ""},
		{"nochg", "dyndns2", req, []step{{"GET", uri, "", h, 200, "nochg 192.0.2.7"}}, "nochg 192.0.2.7", ""},
		{"badauth", "dyndns2", req, []step{{"GET", uri, "", h, 200, "badauth"}}, "", "members.dyndns.org answered badauth: the user name or password is wrong"},
		{"401", "dyndns2", req, []step{{"GET", uri, "", h, 401, "Unauthorized"}}, "", "answered badauth"},
		{"nohost", "dyndns2", req, []step{{"GET", uri, "", h, 200, "nohost"}}, "", "answered nohost: the name does not exist"},
		{"911", "dyndns2", req, []step{{"GET", uri, "", h, 200, "911"}}, "", "answered 911"},
		{"unknown answer", "dyndns2", req, []step{{"GET", uri, "", h, 200, "<html>maintenance</html>"}}, "", "answered \"<html>maintenance</html>\""},
		{"server error", "dyndns2", req, []step{{"GET", uri, "", h, 503, "down"}}, "", "HTTP 503: down"},
		{"wildcard name", "dyndns2", Request{Name: "*.example.com", Secret: "a:b", Opt: req.Opt},
			[]step{{"GET", "/nic/update?hostname=%2A.example.com&myip=192.0.2.7", "", map[string]string{"Authorization": basic("a:b")}, 200, "good 192.0.2.7"}}, "good 192.0.2.7", ""},
		{"no colon in the secret", "dyndns2", Request{Name: "home.example.com", Secret: "justonetoken", Opt: req.Opt}, nil, "", "user:password"},
	})
}

// TestCustom_RDNS32: the custom URL client puts the name, address, TTL and secret into the URL (query-escaped) and body (raw), uses the method, never puts
// the URL or the answer's body in a result, and fails on a non-2xx status.
func TestCustom_RDNS32(t *testing.T) {
	// the URLs need the stub's address: each case builds its options from it
	for _, tc := range []struct {
		name    string
		opt     func(base string) map[string]string
		secret  string
		steps   func() []step
		want    string
		wantErr string
	}{
		{"GET with the secret in the query", func(b string) map[string]string {
			return map[string]string{"url": b + "/upd?k={secret}&h={name}&a={ip}&t={ttl}"}
		}, "a b&c\n", func() []step {
			return []step{{"GET", "/upd?k=a+b%26c&h=home.example.com&a=192.0.2.7&t=300", "", nil, 200, "tok-in-body"}}
		}, "HTTP 200", ""},
		{"POST with a body", func(b string) map[string]string {
			return map[string]string{"url": b + "/api/{name}", "method": "POST", "body": "ip={ip}&user={user}&pw={password}", "content_type": "text/plain"}
		}, "bob:pa:ss\n", func() []step {
			return []step{{"POST", "/api/home.example.com", "ip=192.0.2.7&user=bob&pw=pa:ss", map[string]string{"Content-Type": "text/plain"}, 204, ""}}
		}, "HTTP 204", ""},
		{"PUT default content type", func(b string) map[string]string {
			return map[string]string{"url": b + "/x", "method": "PUT", "body": "a={ip}"}
		}, "", func() []step {
			return []step{{"PUT", "/x", "a=192.0.2.7", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 200, ""}}
		}, "HTTP 200", ""},
		{"failure", func(b string) map[string]string { return map[string]string{"url": b + "/upd?k={secret}"} }, "tok123456\n", func() []step {
			return []step{{"GET", "/upd?k=tok123456", "", nil, 403, "bad tok123456"}}
		}, "", "answered HTTP 403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stubServer(t, tc.steps())
			c := newCustom()
			pointAt(t, c, s)
			got, err := c.Update(context.Background(), Request{Name: "home.example.com", IP: testIP, TTL: 300, Secret: tc.secret, Opt: tc.opt(s.URL)})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "tok123456") {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

// TestCheckCustom_RDNS32: the URL must be https without credentials or a placeholder in the host; only the known placeholders; GET has no body.
func TestCheckCustom_RDNS32(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  map[string]string
		want string
	}{
		{"fine", map[string]string{"url": "https://u.example.com/p?k={secret}&ip={ip}"}, ""},
		{"http", map[string]string{"url": "http://u.example.com/p"}, "https://"},
		{"no host", map[string]string{"url": "https:///p"}, "https://"},
		{"credentials", map[string]string{"url": "https://u:p@example.com/p"}, "credentials"},
		{"secret in the host", map[string]string{"url": "https://{secret}.example.com/p"}, "host part"},
		{"secret as the host", map[string]string{"url": "https://{secret}/p"}, "host part"},
		{"unknown placeholder", map[string]string{"url": "https://u.example.com/{token}"}, "unknown placeholder {token}"},
		{"bad method", map[string]string{"url": "https://u.example.com/", "method": "DELETE"}, "method"},
		{"default GET with a body", map[string]string{"url": "https://u.example.com/", "body": "x"}, "not sent with GET"},
		{"GET named with a body", map[string]string{"url": "https://u.example.com/", "method": "GET", "body": "x"}, "not sent with GET"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckCustom(tc.opt)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTokenURLProviders_RDNS33: each token-in-the-URL provider sends exactly its documented GET and reads its answer; the token never reaches a result or an error.
func TestTokenURLProviders_RDNS33(t *testing.T) {
	g := func(uri, resp string) []step { return []step{{"GET", uri, "", nil, 200, resp}} }
	r := func(name string) Request { return Request{Name: name, Secret: "tok123456\n"} }
	runProv(t, []provCase{
		{"ok", "duckdns", r("home.duckdns.org"), g("/update?domains=home&ip=192.0.2.7&token=tok123456", "OK"), "OK 192.0.2.7", ""},
		{"two labels", "duckdns", r("a.b.duckdns.org"), g("/update?domains=a.b&ip=192.0.2.7&token=tok123456", "OK"), "OK 192.0.2.7", ""},
		{"KO", "duckdns", r("home.duckdns.org"), g("/update?domains=home&ip=192.0.2.7&token=tok123456", "KO"), "", "answered KO"},
		{"http error", "duckdns", r("home.duckdns.org"), []step{{"GET", "/update?domains=home&ip=192.0.2.7&token=tok123456", "", nil, 500, "oops"}}, "", "HTTP 500: oops"},
		{"not under duckdns.org", "duckdns", r("home.example.com"), nil, "", "not a name under duckdns.org"},

		{"updated", "freedns", r("home.example.com"), g("/u/tok123456/?address=192.0.2.7", "Updated 1 host(s) home.example.com to 192.0.2.7 in 0.138 seconds"), "updated 192.0.2.7", ""},
		{"unchanged", "freedns", r("home.example.com"), g("/u/tok123456/?address=192.0.2.7", "ERROR: Address 192.0.2.7 has not changed."), "already 192.0.2.7", ""},
		{"error", "freedns", r("home.example.com"), g("/u/tok123456/?address=192.0.2.7", "ERROR: Invalid update URL (2)"), "", "FreeDNS answered: ERROR: Invalid update URL (2)"},

		{"ok", "freemyip", r("home.freemyip.com"), g("/update?domain=home.freemyip.com&myip=192.0.2.7&token=tok123456", "OK"), "OK 192.0.2.7", ""},
		{"error", "freemyip", r("home.freemyip.com"), g("/update?domain=home.freemyip.com&myip=192.0.2.7&token=tok123456", "ERROR"), "", "freemyip answered ERROR"},

		{"ok", "namecheap", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456"}, g("/update?domain=example.com&host=home&ip=192.0.2.7&password=tok123456",
			`<?xml version="1.0"?><interface-response><Command>SETDNSHOST</Command><ErrCount>0</ErrCount><errors /><Done>true</Done></interface-response>`), "updated 192.0.2.7", ""},
		{"apex", "namecheap", Request{Name: "example.com", Zone: "example.com", Secret: "tok123456"}, g("/update?domain=example.com&host=%40&ip=192.0.2.7&password=tok123456",
			`<interface-response><ErrCount>0</ErrCount></interface-response>`), "updated 192.0.2.7", ""},
		{"error", "namecheap", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456"}, g("/update?domain=example.com&host=home&ip=192.0.2.7&password=tok123456",
			`<interface-response><ErrCount>1</ErrCount><errors><Err1>Passwords do not match</Err1></errors></interface-response>`), "", "Namecheap answered: Passwords do not match"},
		{"outside the zone", "namecheap", Request{Name: "home.other.org", Zone: "example.com", Secret: "tok123456"}, nil, "", "not inside the zone"},

		{"ok", "dnsexit2", r("home.example.com"), g("/dns/ud/?apikey=tok123456&host=home.example.com&ip=192.0.2.7", `{"code":0,"message":"Success"}`), "updated 192.0.2.7", ""},
		{"error", "dnsexit2", r("home.example.com"), g("/dns/ud/?apikey=tok123456&host=home.example.com&ip=192.0.2.7", `{"code":1,"message":"Invalid key"}`), "", "DNSExit answered 1: Invalid key"},

		{"ok", "njalla", r("home.example.com"), g("/update/?a=192.0.2.7&h=home.example.com&k=tok123456", `{"status":200,"message":"record updated","value":{"A":"192.0.2.7"}}`), "record updated 192.0.2.7", ""},
		{"error", "njalla", r("home.example.com"), g("/update/?a=192.0.2.7&h=home.example.com&k=tok123456", `{"status":403,"message":"Invalid key"}`), "", "Njalla answered 403: Invalid key"},
		{"empty secret", "njalla", Request{Name: "home.example.com", Secret: "# nothing\n"}, nil, "", "no token"},
		{"spaces in the secret", "njalla", Request{Name: "home.example.com", Secret: "two words"}, nil, "", "not a token"},
	})
}

func jsonH(auth string) map[string]string {
	return map[string]string{"Authorization": auth, "Content-Type": "application/json"}
}

// TestRESTProviders_RDNS34: each REST provider finds the A record of the name, leaves it when it is right, replaces it when not, creates it when absent,
// refuses two records, and reports the provider's error without the credentials.
func TestRESTProviders_RDNS34(t *testing.T) {
	zr := func(name, zone, secret string) Request { return Request{Name: name, Zone: zone, Secret: secret} }
	bearer := map[string]string{"Authorization": "Bearer tok123456"}
	bj := jsonH("Bearer tok123456")

	doBase := "/v2/domains/example.com/records"
	doList := doBase + "?name=home.example.com&per_page=200&type=A"
	hz := "/v1/zones/example.com/rrsets"
	pk := map[string]string{"Content-Type": "application/json"}
	pkA, pkS := `"apikey":"pk1_abc"`, `"secretapikey":"sk1_def"`
	gd := map[string]string{"Authorization": "sso-key KEY1:SEC1", "Accept": "application/json"}
	gdj := map[string]string{"Authorization": "sso-key KEY1:SEC1", "Content-Type": "application/json"}
	ion := map[string]string{"X-API-Key": "pfx.sec"}
	ionj := map[string]string{"X-API-Key": "pfx.sec", "Content-Type": "application/json"}
	zid := "f4a3e5d0-0000-4000-8000-000000000001"
	ionRec := "/dns/v1/zones/" + zid + "?recordName=home.example.com&recordType=A"
	dsH := map[string]string{"Authorization": basic("tok:sec")}
	dsJ := map[string]string{"Authorization": basic("tok:sec"), "Content-Type": "application/json"}

	runProv(t, []provCase{
		// DigitalOcean
		{"create", "digitalocean", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", doList, "", bearer, 200, `{"domain_records":[]}`},
			{"POST", doBase, `{"data":"192.0.2.7","name":"home","ttl":300,"type":"A"}`, bj, 201, `{"domain_record":{"id":42}}`}}, "created 42", ""},
		{"update", "digitalocean", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", doList, "", bearer, 200, `{"domain_records":[{"id":7,"type":"A","name":"home","data":"198.51.100.1","ttl":300}]}`},
			{"PUT", doBase + "/7", `{"data":"192.0.2.7","ttl":300}`, bj, 200, `{}`}}, "updated 7", ""},
		{"already", "digitalocean", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", doList, "", bearer, 200, `{"domain_records":[{"id":7,"data":"192.0.2.7","ttl":300}]}`}}, "already 192.0.2.7", ""},
		{"two records", "digitalocean", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", doList, "", bearer, 200, `{"domain_records":[{"id":7,"data":"1.1.1.1","ttl":300},{"id":8,"data":"2.2.2.2","ttl":300}]}`}}, "", "2 A records hold home.example.com"},
		{"unauthorized", "digitalocean", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", doList, "", bearer, 401, `{"id":"unauthorized","message":"Unable to authenticate you"}`}}, "", "DigitalOcean answered HTTP 401"},
		{"apex", "digitalocean", zr("example.com", "example.com", "tok123456"), []step{
			{"GET", doBase + "?name=example.com&per_page=200&type=A", "", bearer, 200, `{"domain_records":[]}`},
			{"POST", doBase, `{"data":"192.0.2.7","name":"@","ttl":300,"type":"A"}`, bj, 201, `{"domain_record":{"id":1}}`}}, "created 1", ""},

		// Gandi
		{"create", "gandi", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456", TTL: 300}, []step{
			{"GET", "/v5/livedns/domains/example.com/records/home/A", "", bearer, 404, `{"status":"error","message":"not found"}`},
			{"PUT", "/v5/livedns/domains/example.com/records/home/A", `{"rrset_ttl":300,"rrset_values":["192.0.2.7"]}`, bj, 201, `{"message":"DNS Record Created"}`}}, "created home", ""},
		{"update", "gandi", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456", TTL: 300}, []step{
			{"GET", "/v5/livedns/domains/example.com/records/home/A", "", bearer, 200, `{"rrset_name":"home","rrset_type":"A","rrset_ttl":300,"rrset_values":["198.51.100.1"]}`},
			{"PUT", "/v5/livedns/domains/example.com/records/home/A", `{"rrset_ttl":300,"rrset_values":["192.0.2.7"]}`, bj, 201, `{}`}}, "updated home", ""},
		{"already", "gandi", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456", TTL: 300}, []step{
			{"GET", "/v5/livedns/domains/example.com/records/home/A", "", bearer, 200, `{"rrset_ttl":300,"rrset_values":["192.0.2.7"]}`}}, "already 192.0.2.7", ""},
		{"forbidden", "gandi", Request{Name: "home.example.com", Zone: "example.com", Secret: "tok123456", TTL: 300}, []step{
			{"GET", "/v5/livedns/domains/example.com/records/home/A", "", bearer, 403, `{"status":"error","message":"forbidden"}`}}, "", "Gandi answered HTTP 403"},

		// Hetzner
		{"create", "hetzner", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", hz + "/home/A", "", bearer, 404, `{"error":{"code":"not_found"}}`},
			{"POST", hz, `{"name":"home","records":[{"value":"192.0.2.7"}],"ttl":300,"type":"A"}`, bj, 201, `{}`}}, "created home", ""},
		{"new address", "hetzner", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", hz + "/home/A", "", bearer, 200, `{"rrset":{"ttl":300,"records":[{"value":"198.51.100.1","comment":""}]}}`},
			{"POST", hz + "/home/A/actions/set_records", `{"records":[{"value":"192.0.2.7"}]}`, bj, 201, `{}`}}, "updated home", ""},
		{"new ttl", "hetzner", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", hz + "/home/A", "", bearer, 200, `{"rrset":{"ttl":60,"records":[{"value":"192.0.2.7"}]}}`},
			{"POST", hz + "/home/A/actions/change_ttl", `{"ttl":300}`, bj, 201, `{}`}}, "updated home", ""},
		{"already", "hetzner", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", hz + "/home/A", "", bearer, 200, `{"rrset":{"ttl":300,"records":[{"value":"192.0.2.7"}]}}`}}, "already 192.0.2.7", ""},

		// Porkbun
		{"create", "porkbun", Request{Name: "home.example.com", Zone: "example.com", Secret: "pk1_abc:sk1_def", TTL: 600}, []step{
			{"POST", "/api/json/v3/dns/retrieveByNameType/example.com/A/home", `{` + pkA + `,` + pkS + `}`, pk, 200, `{"status":"SUCCESS","records":[]}`},
			{"POST", "/api/json/v3/dns/create/example.com", `{` + pkA + `,"content":"192.0.2.7","name":"home",` + pkS + `,"ttl":"600","type":"A"}`, pk, 200, `{"status":"SUCCESS","id":1}`}}, "created home", ""},
		{"update", "porkbun", Request{Name: "home.example.com", Zone: "example.com", Secret: "pk1_abc:sk1_def", TTL: 600}, []step{
			{"POST", "/api/json/v3/dns/retrieveByNameType/example.com/A/home", `{` + pkA + `,` + pkS + `}`, pk, 200, `{"status":"SUCCESS","records":[{"id":"9","content":"198.51.100.1","ttl":"600"}]}`},
			{"POST", "/api/json/v3/dns/editByNameType/example.com/A/home", `{` + pkA + `,"content":"192.0.2.7",` + pkS + `,"ttl":"600"}`, pk, 200, `{"status":"SUCCESS"}`}}, "updated home", ""},
		{"apex create", "porkbun", Request{Name: "example.com", Zone: "example.com", Secret: "pk1_abc:sk1_def", TTL: 600}, []step{
			{"POST", "/api/json/v3/dns/retrieveByNameType/example.com/A", `{` + pkA + `,` + pkS + `}`, pk, 200, `{"status":"SUCCESS","records":[]}`},
			{"POST", "/api/json/v3/dns/create/example.com", `{` + pkA + `,"content":"192.0.2.7","name":"",` + pkS + `,"ttl":"600","type":"A"}`, pk, 200, `{"status":"SUCCESS","id":2}`}}, "created @", ""},
		{"already", "porkbun", Request{Name: "home.example.com", Zone: "example.com", Secret: "pk1_abc:sk1_def", TTL: 600}, []step{
			{"POST", "/api/json/v3/dns/retrieveByNameType/example.com/A/home", `{` + pkA + `,` + pkS + `}`, pk, 200, `{"status":"SUCCESS","records":[{"id":"9","content":"192.0.2.7","ttl":"600"}]}`}}, "already 192.0.2.7", ""},
		{"bad key", "porkbun", Request{Name: "home.example.com", Zone: "example.com", Secret: "pk1_abc:sk1_def", TTL: 600}, []step{
			{"POST", "/api/json/v3/dns/retrieveByNameType/example.com/A/home", `{` + pkA + `,` + pkS + `}`, pk, 403, `{"status":"ERROR","message":"Invalid API key."}`}}, "", "Porkbun answered ERROR: Invalid API key."},

		// GoDaddy
		{"create", "godaddy", Request{Name: "home.example.com", Zone: "example.com", Secret: "KEY1:SEC1", TTL: 600}, []step{
			{"GET", "/v1/domains/example.com/records/A/home", "", gd, 200, `[]`},
			{"PUT", "/v1/domains/example.com/records/A/home", `[{"data":"192.0.2.7","ttl":600}]`, gdj, 200, `{}`}}, "created home", ""},
		{"update", "godaddy", Request{Name: "home.example.com", Zone: "example.com", Secret: "KEY1:SEC1", TTL: 600}, []step{
			{"GET", "/v1/domains/example.com/records/A/home", "", gd, 200, `[{"data":"198.51.100.1","name":"home","ttl":600,"type":"A"}]`},
			{"PUT", "/v1/domains/example.com/records/A/home", `[{"data":"192.0.2.7","ttl":600}]`, gdj, 200, `{}`}}, "updated home", ""},
		{"forbidden", "godaddy", Request{Name: "home.example.com", Zone: "example.com", Secret: "KEY1:SEC1", TTL: 600}, []step{
			{"GET", "/v1/domains/example.com/records/A/home", "", gd, 403, `{"code":"ACCESS_DENIED","message":"Authenticated user is not allowed access"}`}}, "", "GoDaddy answered HTTP 403: {\"code\":\"ACCESS_DENIED\""},

		// IONOS
		{"create", "ionos", Request{Name: "home.example.com", Zone: zid, Secret: "pfx.sec"}, []step{
			{"GET", ionRec, "", ion, 200, `{"id":"` + zid + `","records":[]}`},
			{"POST", "/dns/v1/zones/" + zid + "/records", `[{"content":"192.0.2.7","disabled":false,"name":"home.example.com","prio":0,"ttl":300,"type":"A"}]`, ionj, 201, `[]`}}, "created home.example.com", ""},
		{"update", "ionos", Request{Name: "home.example.com", Zone: zid, Secret: "pfx.sec"}, []step{
			{"GET", ionRec, "", ion, 200, `{"records":[{"id":"r1","name":"home.example.com","type":"A","content":"198.51.100.1","ttl":300}]}`},
			{"PUT", "/dns/v1/zones/" + zid + "/records/r1", `{"content":"192.0.2.7","disabled":false,"prio":0,"ttl":300}`, ionj, 200, `{}`}}, "updated r1", ""},
		{"zone looked up", "ionos", Request{Name: "home.example.com", Secret: "pfx.sec"}, []step{
			{"GET", "/dns/v1/zones", "", ion, 200, `[{"id":"z2","name":"other.org","type":"NATIVE"},{"id":"z1","name":"example.com","type":"NATIVE"}]`},
			{"GET", "/dns/v1/zones/z1?recordName=home.example.com&recordType=A", "", ion, 200, `{"records":[{"id":"r1","content":"192.0.2.7","ttl":300}]}`}}, "already 192.0.2.7", ""},
		{"no zone holds it", "ionos", Request{Name: "home.example.net", Secret: "pfx.sec"}, []step{
			{"GET", "/dns/v1/zones", "", ion, 200, `[{"id":"z1","name":"example.com"}]`}}, "", "no IONOS zone of this key holds home.example.net"},
		{"unauthorized", "ionos", Request{Name: "home.example.com", Zone: zid, Secret: "pfx.sec"}, []step{
			{"GET", ionRec, "", ion, 401, `[{"code":"UNAUTHORIZED"}]`}}, "", "IONOS answered HTTP 401"},

		// Domeneshop
		{"create", "domeneshop", zr("home.example.com", "example.com", "tok:sec"), []step{
			{"GET", "/v0/domains?domain=example.com", "", dsH, 200, `[{"id":12,"domain":"example.com"}]`},
			{"GET", "/v0/domains/12/dns?host=home&type=A", "", dsH, 200, `[]`},
			{"POST", "/v0/domains/12/dns", `{"data":"192.0.2.7","host":"home","ttl":300,"type":"A"}`, dsJ, 201, `{"id":99}`}}, "created home", ""},
		{"update", "domeneshop", zr("home.example.com", "example.com", "tok:sec"), []step{
			{"GET", "/v0/domains?domain=example.com", "", dsH, 200, `[{"id":12,"domain":"example.com"}]`},
			{"GET", "/v0/domains/12/dns?host=home&type=A", "", dsH, 200, `[{"id":5,"host":"home","type":"A","data":"198.51.100.1","ttl":300}]`},
			{"PUT", "/v0/domains/12/dns/5", `{"data":"192.0.2.7","host":"home","ttl":300,"type":"A"}`, dsJ, 204, ``}}, "updated 5", ""},
		{"not this token's domain", "domeneshop", zr("home.example.com", "example.com", "tok:sec"), []step{
			{"GET", "/v0/domains?domain=example.com", "", dsH, 200, `[]`}}, "", "not one of this token's Domeneshop domains"},

		// Hostinger
		{"create", "hostinger", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", "/api/dns/v1/zones/example.com", "", map[string]string{"Authorization": "Bearer tok123456"}, 200, `[{"name":"@","type":"A","ttl":300,"records":[{"content":"203.0.113.1"}]}]`},
			{"PUT", "/api/dns/v1/zones/example.com", `{"overwrite":true,"zone":[{"name":"home","records":[{"content":"192.0.2.7"}],"ttl":300,"type":"A"}]}`, bj, 200, `{}`}}, "created home", ""},
		{"update", "hostinger", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", "/api/dns/v1/zones/example.com", "", bearer, 200, `[{"name":"home","type":"A","ttl":300,"records":[{"content":"198.51.100.1"}]}]`},
			{"PUT", "/api/dns/v1/zones/example.com", `{"overwrite":true,"zone":[{"name":"home","records":[{"content":"192.0.2.7"}],"ttl":300,"type":"A"}]}`, bj, 200, `{}`}}, "updated home", ""},
		{"already", "hostinger", zr("home.example.com", "example.com", "tok123456"), []step{
			{"GET", "/api/dns/v1/zones/example.com", "", bearer, 200, `[{"name":"home","type":"A","ttl":300,"records":[{"content":"192.0.2.7"}]}]`}}, "already 192.0.2.7", ""},

		// PowerDNS
		{"replaced", "powerdns", zr("home.example.com", "example.com", "pdnskey123"), []step{
			{"PATCH", "/api/v1/servers/localhost/zones/example.com.", `{"rrsets":[{"changetype":"REPLACE","name":"home.example.com.","records":[{"content":"192.0.2.7","disabled":false}],"ttl":300,"type":"A"}]}`,
				map[string]string{"X-API-Key": "pdnskey123", "Content-Type": "application/json"}, 204, ``}}, "replaced 192.0.2.7", ""},
		{"server id", "powerdns", Request{Name: "home.example.com", Zone: "example.com", Secret: "pdnskey123", Opt: map[string]string{"server_id": "ns1"}}, []step{
			{"PATCH", "/api/v1/servers/ns1/zones/example.com.", `{"rrsets":[{"changetype":"REPLACE","name":"home.example.com.","records":[{"content":"192.0.2.7","disabled":false}],"ttl":300,"type":"A"}]}`,
				map[string]string{"X-API-Key": "pdnskey123"}, 204, ``}}, "replaced 192.0.2.7", ""},
		{"no such zone", "powerdns", zr("home.example.com", "example.com", "pdnskey123"), []step{
			{"PATCH", "/api/v1/servers/localhost/zones/example.com.", `{"rrsets":[{"changetype":"REPLACE","name":"home.example.com.","records":[{"content":"192.0.2.7","disabled":false}],"ttl":300,"type":"A"}]}`, nil, 422, `{"error":"Could not find domain 'example.com.'"}`}}, "", "PowerDNS answered HTTP 422"},
	})
}

func sha1h(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

// TestSignedRESTProviders_RDNS34: NearlyFreeSpeech.NET and DNS Made Easy sign each request (checked here with an independent computation), DNSPod takes
// its token in the form, netcup logs in and out around its two calls, Azure signs in with the client secret first.
func TestSignedRESTProviders_RDNS34(t *testing.T) {
	// NearlyFreeSpeech.NET: login;timestamp;salt;SHA1(login;timestamp;salt;apikey;path;SHA1(body))
	nfBody := "data=192.0.2.7&name=home&ttl=300&type=A"
	nfPath := "/dns/example.com/replaceRR"
	nfSig := sha1h("alice;1796558400;SALT0123;KEY;" + nfPath + ";" + sha1h(nfBody))
	// DNS Made Easy: HMAC-SHA1 of the request date with the secret key
	date := "Sun, 06 Dec 2026 12:00:00 GMT"
	hm := hmac.New(sha1.New, []byte("secretkey1"))
	hm.Write([]byte(date))
	dme := func() map[string]string {
		return map[string]string{"x-dnsme-apiKey": "apikey1", "x-dnsme-requestDate": date, "x-dnsme-hmac": hex.EncodeToString(hm.Sum(nil))}
	}
	dmeJ := dme()
	dmeJ["Content-Type"] = "application/json"
	dpAuth := "login_token=12345%2Ctokenabc"
	dpForm := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	dpFields := "&record_line=%E9%BB%98%E8%AE%A4&record_type=A&sub_domain=home&ttl=600&value=192.0.2.7"
	nc := "/run/webservice/servers/endpoint.php?JSON"
	ncAuth := `"apikey":"apikey1","apisessionid":"sess1","customernumber":"12345"`
	ncLogin := step{"POST", nc, `{"action":"login","param":{"apikey":"apikey1","apipassword":"apipw1","customernumber":"12345"}}`, nil, 200, `{"status":"success","responsedata":{"apisessionid":"sess1"}}`}
	ncInfo := func(recs string) step {
		return step{"POST", nc, `{"action":"infoDnsRecords","param":{` + ncAuth + `,"domainname":"example.com"}}`, nil, 200, `{"status":"success","responsedata":{"dnsrecords":[` + recs + `]}}`}
	}
	ncLogout := step{"POST", nc, `{"action":"logout","param":{` + ncAuth + `}}`, nil, 200, `{"status":"success"}`}
	azPath := "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/dnsZones/example.com/A/home?api-version=2018-05-01"
	azTok := step{"POST", "/tenant1/oauth2/v2.0/token", "client_id=cid&client_secret=csecret&grant_type=client_credentials&scope=https%3A%2F%2Fmanagement.azure.com%2F.default",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 200, `{"access_token":"AT","token_type":"Bearer"}`}
	azH := map[string]string{"Authorization": "Bearer AT"}
	azOpt := map[string]string{"subscription": "sub1", "resource_group": "rg1"}
	azBody := `{"properties":{"ARecords":[{"ipv4Address":"192.0.2.7"}],"TTL":300}}`

	runProv(t, []provCase{
		{"replaceRR", "nfsn", Request{Name: "home.example.com", Zone: "example.com", Secret: "alice:KEY"}, []step{
			{"POST", nfPath, nfBody, map[string]string{"X-NFSN-Authentication": "alice;1796558400;SALT0123;" + nfSig, "Content-Type": "application/x-www-form-urlencoded"}, 200, ``}}, "replaced 192.0.2.7", ""},
		{"error", "nfsn", Request{Name: "home.example.com", Zone: "example.com", Secret: "alice:KEY"}, []step{
			{"POST", nfPath, nfBody, nil, 403, `{"error":"Invalid login"}`}}, "", "NearlyFreeSpeech.NET answered HTTP 403"},

		{"create", "dnsmadeeasy", Request{Name: "home.example.com", Zone: "example.com", Secret: "apikey1:secretkey1"}, []step{
			{"GET", "/V2.0/dns/managed/id/example.com", "", dme(), 200, `{"id":123,"name":"example.com"}`},
			{"GET", "/V2.0/dns/managed/123/records?recordName=home&type=A", "", dme(), 200, `{"data":[]}`},
			{"POST", "/V2.0/dns/managed/123/records/", `{"gtdLocation":"DEFAULT","name":"home","ttl":300,"type":"A","value":"192.0.2.7"}`, dmeJ, 201, `{"id":1}`}}, "created home.example.com", ""},
		{"update", "dnsmadeeasy", Request{Name: "home.example.com", Zone: "example.com", Secret: "apikey1:secretkey1"}, []step{
			{"GET", "/V2.0/dns/managed/id/example.com", "", dme(), 200, `{"id":123}`},
			{"GET", "/V2.0/dns/managed/123/records?recordName=home&type=A", "", dme(), 200, `{"data":[{"id":77,"name":"home","type":"A","value":"198.51.100.1","ttl":300}]}`},
			{"PUT", "/V2.0/dns/managed/123/records/77", `{"gtdLocation":"DEFAULT","id":77,"name":"home","ttl":300,"type":"A","value":"192.0.2.7"}`, dmeJ, 200, `{}`}}, "updated 77", ""},
		{"bad key", "dnsmadeeasy", Request{Name: "home.example.com", Zone: "example.com", Secret: "apikey1:secretkey1"}, []step{
			{"GET", "/V2.0/dns/managed/id/example.com", "", dme(), 403, `{"error":["Invalid API key"]}`}}, "", "DNS Made Easy answered HTTP 403"},

		{"create", "dnspodcn", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345,tokenabc", TTL: 600}, []step{
			{"POST", "/Record.List", "domain=example.com&format=json&" + dpAuth + "&record_type=A&sub_domain=home", dpForm, 200, `{"status":{"code":"10","message":"No records on the list"}}`},
			{"POST", "/Record.Create", "domain=example.com&format=json&" + dpAuth + dpFields, dpForm, 200, `{"status":{"code":"1"},"record":{"id":"555"}}`}}, "created 555", ""},
		{"update", "dnspodcn", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345,tokenabc", TTL: 600}, []step{
			{"POST", "/Record.List", "domain=example.com&format=json&" + dpAuth + "&record_type=A&sub_domain=home", dpForm, 200, `{"status":{"code":"1"},"records":[{"id":"88","value":"198.51.100.1","ttl":"600"}]}`},
			{"POST", "/Record.Modify", "domain=example.com&format=json&" + dpAuth + "&record_id=88" + dpFields, dpForm, 200, `{"status":{"code":"1"}}`}}, "updated 88", ""},
		{"login failed", "dnspodcn", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345,tokenabc", TTL: 600}, []step{
			{"POST", "/Record.List", "domain=example.com&format=json&" + dpAuth + "&record_type=A&sub_domain=home", dpForm, 200, `{"status":{"code":"-1","message":"Login fail"}}`}}, "", "DNSPod answered -1: Login fail"},

		{"update", "netcup", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345:apikey1:apipw1"}, []step{
			ncLogin, ncInfo(`{"id":"1","hostname":"home","type":"A","priority":"0","destination":"198.51.100.1"},{"id":"2","hostname":"@","type":"A","priority":"0","destination":"203.0.113.1"}`),
			{"POST", nc, `{"action":"updateDnsRecords","param":{` + ncAuth + `,"dnsrecordset":{"dnsrecords":[{"deleterecord":false,"destination":"192.0.2.7","hostname":"home","id":"1","priority":"0","type":"A"}]},"domainname":"example.com"}}`, nil, 200, `{"status":"success"}`},
			ncLogout}, "updated home", ""},
		{"create", "netcup", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345:apikey1:apipw1"}, []step{
			ncLogin, ncInfo(``),
			{"POST", nc, `{"action":"updateDnsRecords","param":{` + ncAuth + `,"dnsrecordset":{"dnsrecords":[{"deleterecord":false,"destination":"192.0.2.7","hostname":"home","type":"A"}]},"domainname":"example.com"}}`, nil, 200, `{"status":"success"}`},
			ncLogout}, "created home", ""},
		{"already", "netcup", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345:apikey1:apipw1"}, []step{
			ncLogin, ncInfo(`{"id":"1","hostname":"home","type":"A","priority":"0","destination":"192.0.2.7"}`), ncLogout}, "already 192.0.2.7", ""},
		{"login refused", "netcup", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345:apikey1:apipw1"}, []step{
			{"POST", nc, `{"action":"login","param":{"apikey":"apikey1","apipassword":"apipw1","customernumber":"12345"}}`, nil, 200, `{"status":"error","shortmessage":"Login failed","longmessage":"Api key not valid"}`}}, "", "netcup answered login: Login failed Api key not valid"},
		{"secret form", "netcup", Request{Name: "home.example.com", Zone: "example.com", Secret: "12345:apikey1"}, nil, "", "CUSTOMERNUMBER:APIKEY:APIPASSWORD"},

		{"create", "azure", Request{Name: "home.example.com", Zone: "example.com", Secret: "tenant1:cid:csecret", Opt: azOpt}, []step{
			azTok, {"GET", azPath, "", azH, 404, `{"error":{"code":"NotFound"}}`},
			{"PUT", azPath, azBody, jsonH("Bearer AT"), 201, `{}`}}, "created home", ""},
		{"update", "azure", Request{Name: "home.example.com", Zone: "example.com", Secret: "tenant1:cid:csecret", Opt: azOpt}, []step{
			azTok, {"GET", azPath, "", azH, 200, `{"properties":{"TTL":3600,"ARecords":[{"ipv4Address":"198.51.100.1"}]}}`},
			{"PUT", azPath, azBody, jsonH("Bearer AT"), 200, `{}`}}, "updated home", ""},
		{"already", "azure", Request{Name: "home.example.com", Zone: "example.com", Secret: "tenant1:cid:csecret", Opt: azOpt}, []step{
			azTok, {"GET", azPath, "", azH, 200, `{"properties":{"TTL":300,"ARecords":[{"ipv4Address":"192.0.2.7"}]}}`}}, "already 192.0.2.7", ""},
		{"sign-in refused", "azure", Request{Name: "home.example.com", Zone: "example.com", Secret: "tenant1:cid:csecret", Opt: azOpt}, []step{
			{"POST", "/tenant1/oauth2/v2.0/token", "client_id=cid&client_secret=csecret&grant_type=client_credentials&scope=https%3A%2F%2Fmanagement.azure.com%2F.default", nil, 401,
				`{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}`}}, "", "Azure DNS refused the sign-in (HTTP 401): AADSTS7000215: Invalid client secret provided."},
		{"zone mismatch", "azure", Request{Name: "home.example.org", Zone: "example.com", Secret: "tenant1:cid:csecret", Opt: azOpt}, nil, "", "not inside the zone"},
	})
}

// TestSpecs_RDNS32: every registered provider has the documents the validator and the docs read: a label, a family, a secret form and the API version it
// was built against; a provider that needs options names them.
func TestSpecs_RDNS32(t *testing.T) {
	want := []string{"azure", "cloudflare", "custom", "digitalocean", "dnsexit2", "dnsmadeeasy", "dnspodcn", "domeneshop", "duckdns", "dyndns2", "freedns", "freemyip", "gandi", "godaddy",
		"hetzner", "hostinger", "ionos", "namecheap", "netcup", "nfsn", "njalla", "porkbun", "powerdns", "rfc2136", "route53"}
	if got := Providers(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("providers\n got %v\nwant %v", got, want)
	}
	for _, n := range want {
		s, ok := Lookup(n)
		if !ok {
			continue
		}
		if s.Label == "" || s.Family == "" || s.Secret == "" || s.API == "" || s.New == nil || s.Proven {
			t.Errorf("%s: incomplete spec %+v", n, s)
		}
		if s.Zone == ZoneRequired && s.ZoneHelp == "" {
			t.Errorf("%s: a required zone with no help", n)
		}
	}
	for svc, host := range Dyndns2Servers {
		if !serverRe.MatchString(host) || strings.Contains(host, "/") {
			t.Errorf("%s: server %q", svc, host)
		}
	}
	if _, err := NewClient("nope"); err == nil || !strings.Contains(err.Error(), "not built") {
		t.Errorf("NewClient: %v", err)
	}
}
