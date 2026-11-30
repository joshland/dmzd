// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestParseAWSCreds_RDNS26: the one-line form and the AWS credentials file form; anything else is refused without echoing the content.
func TestParseAWSCreds_RDNS26(t *testing.T) {
	for _, tc := range []struct{ name, in, id, secret string }{
		{"one line", "AKIAEXAMPLE:abc/def+ghi\n", "AKIAEXAMPLE", "abc/def+ghi"},
		{"credentials file", "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key=abc/def\n# c\n", "AKIAEXAMPLE", "abc/def"},
		{"no secret", "AKIAEXAMPLE\n", "", ""},
		{"empty", "\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ParseAWSCreds(tc.in)
			if tc.id == "" {
				if err == nil || strings.Contains(err.Error(), "AKIA") {
					t.Errorf("err = %v", err)
				}
				return
			}
			if err != nil || c.KeyID != tc.id || c.Secret != tc.secret {
				t.Errorf("got %+v, %v", c, err)
			}
		})
	}
}

type stub struct {
	reqs []*http.Request
	body []string
	h    func(w http.ResponseWriter, r *http.Request)
}

func newStub(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*Route53, *stub) {
	s := &stub{h: h}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.reqs, s.body = append(s.reqs, r), append(s.body, string(b))
		s.h(w, r)
	}))
	t.Cleanup(srv.Close)
	c := NewRoute53()
	c.Endpoint = srv.URL
	c.HTTP.Transport = srv.Client().Transport // the stub's certificate; the real client's redirect rule and timeout stay
	c.Now = func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }
	return c, s
}

var cr = Creds{KeyID: "AKIAEXAMPLE", Secret: "not-a-real-secret"}

// TestRoute53_RDNS26_Upsert: one signed POST to the zone's rrset path, an UPSERT of the A record with the name made absolute, the TTL and the address;
// the answer is the status and the change id; the secret is in no request.
func TestRoute53_RDNS26_Upsert(t *testing.T) {
	c, s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<?xml version="1.0"?><ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/C2682N5HXP0BZ4</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`)
	})
	got, err := c.Upsert(context.Background(), cr, "Z0123456789ABC", "home.example.com", "198.51.100.7", 60)
	if err != nil || got != "PENDING C2682N5HXP0BZ4" {
		t.Fatalf("got %q, %v", got, err)
	}
	r, body := s.reqs[0], s.body[0]
	if r.Method != "POST" || r.URL.Path != "/2013-04-01/hostedzone/Z0123456789ABC/rrset" {
		t.Errorf("request %s %s", r.Method, r.URL.Path)
	}
	for _, want := range []string{"<Action>UPSERT</Action>", "<Name>home.example.com.</Name>", "<Type>A</Type>", "<TTL>60</TTL>", "<Value>198.51.100.7</Value>"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s:\n%s", want, body)
		}
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261126/us-east-1/route53/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=") {
		t.Errorf("Authorization = %s", auth)
	}
	if strings.Contains(auth+body, cr.Secret) {
		t.Error("the secret travelled")
	}
}

// TestRoute53_RDNS26_Errors: AWS's error document becomes "HTTP <code> <Code>: <Message>"; InvalidChangeBatch's messages are joined; a redirect is not
// followed.
func TestRoute53_RDNS26_Errors(t *testing.T) {
	for _, tc := range []struct {
		name, answer, want string
		code               int
	}{
		{"access denied", `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User is not authorized</Message></Error></ErrorResponse>`, "HTTP 403 AccessDenied: User is not authorized", 403},
		{"bad batch", `<InvalidChangeBatch><Messages><Message>RRSet with DNS name x. is not permitted in zone y.</Message></Messages></InvalidChangeBatch>`, "HTTP 400 InvalidChangeBatch: RRSet with DNS name x.", 400},
		{"no document", ``, "Route53 answered HTTP 500", 500},
		{"redirect", ``, "HTTP 302", 302},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.code == 302 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.code)
				io.WriteString(w, tc.answer)
			})
			_, err := c.Upsert(context.Background(), cr, "Z1", "home.example.com", "198.51.100.7", 300)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v", err)
			}
			if len(s.reqs) != 1 {
				t.Errorf("%d requests", len(s.reqs))
			}
		})
	}
}

// TestRoute53_RDNS26_FindZone: the longest suffix that is a public zone of the account; a private zone of the same name is skipped; none is an error
// that says to set `zone`.
func TestRoute53_RDNS26_FindZone(t *testing.T) {
	c, s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("dnsname") {
		case "example.com":
			io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones>`+
				`<HostedZone><Id>/hostedzone/ZPRIVATE</Id><Name>example.com.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone>`+
				`<HostedZone><Id>/hostedzone/ZPUBLIC</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>`+
				`</HostedZones></ListHostedZonesByNameResponse>`)
		default: // AWS lists the zones from that name on: here one that does not match
			io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZOTHER</Id><Name>examplf.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`)
		}
	})
	z, err := c.FindZone(context.Background(), cr, "home.lab.example.com")
	if err != nil || z != "ZPUBLIC" {
		t.Fatalf("zone %q, %v", z, err)
	}
	if len(s.reqs) != 3 || s.reqs[0].URL.Path != "/2013-04-01/hostedzonesbyname" {
		t.Errorf("%d requests, first %s", len(s.reqs), s.reqs[0].URL)
	}
	if _, err := c.FindZone(context.Background(), cr, "home.example.org"); err == nil || !strings.Contains(err.Error(), "set its id as `zone`") {
		t.Errorf("err = %v", err)
	}
}

// TestRoute53_Report67_WildcardFindsTheParentZone: a wildcard record's zone is looked up from its parent name, never with the * label.
func TestRoute53_Report67_WildcardFindsTheParentZone(t *testing.T) {
	c, s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dnsname") == "lab.example.com" {
			io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZLAB</Id><Name>lab.example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`)
			return
		}
		io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones></HostedZones></ListHostedZonesByNameResponse>`)
	})
	z, err := c.FindZone(context.Background(), cr, "*.lab.example.com")
	if err != nil || z != "ZLAB" || strings.Contains(s.reqs[0].URL.RawQuery, "%2A") {
		t.Errorf("zone %q, %v, first query %s", z, err, s.reqs[0].URL.RawQuery)
	}
}

// TestRoute53_Report75_AccessDeniedSaysSetTheZone: a key that may not list zones gets Route53's answer and what to do (set `zone`), and the lookup stops at
// the first refusal.
func TestRoute53_Report75_AccessDeniedSaysSetTheZone(t *testing.T) {
	c, s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User: arn:aws:iam::000000000000:user/k is not authorized to perform: route53:ListHostedZonesByName</Message></Error></ErrorResponse>`)
	})
	_, err := c.FindZone(context.Background(), cr, "home.lab.example.com")
	for _, want := range []string{"Route53 answered HTTP 403 AccessDenied", "this key may not look the zone up: set the hosted zone id as `zone`", "dmzctl ddns add home.lab.example.com --provider route53 --zone"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
	if len(s.reqs) != 1 {
		t.Errorf("%d requests after a refusal", len(s.reqs))
	}
}
