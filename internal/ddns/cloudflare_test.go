// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestParseToken_RDNS28: the first non-empty, non-comment line; a line with spaces or none is refused without echoing it.
func TestParseToken_RDNS28(t *testing.T) {
	if tok, err := ParseToken("\n# cloudflare\nabc_DEF-123\nignored\n"); err != nil || tok != "abc_DEF-123" {
		t.Errorf("got %q, %v", tok, err)
	}
	for _, bad := range []string{"", "\n\n", "Bearer abc\n"} {
		if _, err := ParseToken(bad); err == nil || strings.Contains(err.Error(), "abc") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
}

type cfStub struct {
	reqs []string // "METHOD path?query body"
	auth []string
}

func newCF(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body string)) (*Cloudflare, *cfStub) {
	s := &cfStub{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.reqs = append(s.reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" "+string(b))
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		h(w, r, string(b))
	}))
	t.Cleanup(srv.Close)
	c := NewCloudflare()
	c.Endpoint = srv.URL + "/client/v4"
	c.HTTP.Transport = srv.Client().Transport
	return c, s
}

const zid = "023e105f4ecef8ad9ca31a8372d0c353"

// TestCloudflare_RDNS28_Upsert: a missing record is created (not proxied); an existing one gets only content and ttl (PATCH, so proxied stays); one
// already right gets no write; two A records are refused; the token travels only as the bearer header.
func TestCloudflare_RDNS28_Upsert(t *testing.T) {
	for _, tc := range []struct{ name, list, want, write string }{
		{"missing", `[]`, "created rec-new", `POST /client/v4/zones/` + zid + `/dns_records? {"content":"198.51.100.7","name":"home.example.com","proxied":false,"ttl":300,"type":"A"}`},
		{"stale", `[{"id":"rec-1","content":"198.51.100.1","ttl":300,"proxied":true}]`, "updated rec-1", `PATCH /client/v4/zones/` + zid + `/dns_records/rec-1? {"content":"198.51.100.7","ttl":300}`},
		{"right", `[{"id":"rec-1","content":"198.51.100.7","ttl":300}]`, "already 198.51.100.7", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newCF(t, func(w http.ResponseWriter, r *http.Request, body string) {
				if r.Method == "GET" {
					io.WriteString(w, `{"success":true,"errors":[],"result":`+tc.list+`}`)
					return
				}
				io.WriteString(w, `{"success":true,"errors":[],"result":{"id":"rec-new","content":"198.51.100.7","ttl":300}}`)
			})
			got, err := c.Upsert(context.Background(), "tok-secret", zid, "home.example.com.", "198.51.100.7", 300)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
			if s.reqs[0] != "GET /client/v4/zones/"+zid+"/dns_records?name=home.example.com&type=A " {
				t.Errorf("list request %q", s.reqs[0])
			}
			if tc.write == "" && len(s.reqs) != 1 || tc.write != "" && (len(s.reqs) != 2 || s.reqs[1] != tc.write) {
				t.Errorf("requests:\n%s", strings.Join(s.reqs, "\n"))
			}
			for _, a := range s.auth {
				if a != "Bearer tok-secret" {
					t.Errorf("Authorization %q", a)
				}
			}
			if strings.Contains(strings.Join(s.reqs, " "), "tok-secret") {
				t.Error("the token is in a URL or body")
			}
		})
	}
	c, _ := newCF(t, func(w http.ResponseWriter, r *http.Request, body string) {
		io.WriteString(w, `{"success":true,"result":[{"id":"a","content":"1.2.3.4","ttl":1},{"id":"b","content":"1.2.3.5","ttl":1}]}`)
	})
	if _, err := c.Upsert(context.Background(), "t", zid, "home.example.com", "198.51.100.7", 300); err == nil || !strings.Contains(err.Error(), "2 A records hold home.example.com") {
		t.Errorf("err = %v", err)
	}
}

// TestCloudflare_RDNS28_Errors: Cloudflare's errors array becomes "HTTP <code>: <code> <message>"; a non-JSON answer the status alone; a redirect is
// not followed.
func TestCloudflare_RDNS28_Errors(t *testing.T) {
	for _, tc := range []struct {
		name, answer, want string
		code               int
	}{
		{"bad token", `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, "Cloudflare answered HTTP 403: 10000 Authentication error", 403},
		{"success false on 200", `{"success":false,"errors":[{"code":81057,"message":"Record already exists."}]}`, "HTTP 200: 81057 Record already exists.", 200},
		{"html", `<html>bad gateway</html>`, "Cloudflare answered HTTP 502", 502},
		{"redirect", ``, "Cloudflare answered HTTP 302", 302},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newCF(t, func(w http.ResponseWriter, r *http.Request, body string) {
				if tc.code == 302 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.code)
				io.WriteString(w, tc.answer)
			})
			_, err := c.Upsert(context.Background(), "t", zid, "home.example.com", "198.51.100.7", 300)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(s.reqs) != 1 {
				t.Errorf("err = %v, %d requests", err, len(s.reqs))
			}
		})
	}
}

// TestCloudflare_RDNS28_FindZone: the longest suffix that is a zone the token reads; none is an error naming `zone` and Zone:Read.
func TestCloudflare_RDNS28_FindZone(t *testing.T) {
	c, s := newCF(t, func(w http.ResponseWriter, r *http.Request, body string) {
		if r.URL.Query().Get("name") == "example.com" {
			io.WriteString(w, `{"success":true,"result":[{"id":"`+zid+`","name":"example.com"}]}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":[]}`)
	})
	z, err := c.FindZone(context.Background(), "t", "home.lab.example.com")
	if err != nil || z != zid || len(s.reqs) != 3 {
		t.Fatalf("zone %q, %v, %d requests", z, err, len(s.reqs))
	}
	if _, err := c.FindZone(context.Background(), "t", "home.example.org"); err == nil || !strings.Contains(err.Error(), "set its id as `zone`") {
		t.Errorf("err = %v", err)
	}
}
