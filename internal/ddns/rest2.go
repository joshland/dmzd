// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec: NearlyFreeSpeech and DNS Made Easy define their request signature with SHA-1
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The REST providers with a signed request, a session or a form body (R-DNS-34).

// ---- NearlyFreeSpeech.NET (DNS API) ----

type nfsn struct {
	rest
	Now  func() time.Time
	Salt func() string
}

func randomSalt() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha1hex(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) } // #nosec G401

func (c *nfsn) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 2, "LOGIN:APIKEY")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	if rel == "@" {
		rel = ""
	}
	body := url.Values{"name": {rel}, "type": {"A"}, "data": {r.IP}, "ttl": {strconv.Itoa(r.TTL)}}.Encode()
	path := "/dns/" + esc(r.Zone) + "/replaceRR"
	ts, salt := strconv.FormatInt(c.Now().Unix(), 10), c.Salt()
	sig := sha1hex(strings.Join([]string{ps[0], ts, salt, ps[1], path, sha1hex(body)}, ";"))
	code, resp, err := c.send(ctx, "POST", c.Base+path, map[string]string{
		"X-NFSN-Authentication": strings.Join([]string{ps[0], ts, salt, sig}, ";"),
		"Content-Type":          "application/x-www-form-urlencoded"}, []byte(body))
	if err != nil {
		return "", err
	}
	if code/100 != 2 {
		return "", c.httpError(code, resp)
	}
	return "replaced " + r.IP, nil
}

// ---- DNS Made Easy (REST API V2.0) ----

type dnsMadeEasy struct {
	rest
	Now func() time.Time
}

func (c *dnsMadeEasy) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 2, "APIKEY:SECRETKEY")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	if rel == "@" {
		rel = ""
	}
	hdr := func() map[string]string {
		date := c.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
		m := hmac.New(sha1.New, []byte(ps[1])) // #nosec G401
		m.Write([]byte(date))
		return map[string]string{"x-dnsme-apiKey": ps[0], "x-dnsme-requestDate": date, "x-dnsme-hmac": hex.EncodeToString(m.Sum(nil)), "Accept": "application/json"}
	}
	var dom struct {
		ID int64 `json:"id"`
	}
	if _, err := c.call(ctx, "GET", c.Base+"/V2.0/dns/managed/id/"+esc(r.Zone), hdr(), nil, &dom); err != nil {
		return "", err
	}
	if dom.ID == 0 {
		return "", fmt.Errorf("the domain %s is not one of this key's DNS Made Easy domains", r.Zone)
	}
	ru := c.Base + "/V2.0/dns/managed/" + strconv.FormatInt(dom.ID, 10) + "/records"
	var cur struct {
		Data []struct {
			ID    int64  `json:"id"`
			Value string `json:"value"`
			TTL   int    `json:"ttl"`
		} `json:"data"`
	}
	if _, err := c.call(ctx, "GET", ru+"?"+url.Values{"recordName": {rel}, "type": {"A"}}.Encode(), hdr(), nil, &cur); err != nil {
		return "", err
	}
	rec := map[string]any{"name": rel, "type": "A", "value": r.IP, "ttl": r.TTL, "gtdLocation": "DEFAULT"}
	switch len(cur.Data) {
	case 0:
		if _, err := c.call(ctx, "POST", ru+"/", hdr(), rec, nil); err != nil {
			return "", err
		}
		return "created " + r.Name, nil
	case 1:
		d := cur.Data[0]
		if d.Value == r.IP && d.TTL == r.TTL {
			return "already " + r.IP, nil
		}
		rec["id"] = d.ID
		if _, err := c.call(ctx, "PUT", ru+"/"+strconv.FormatInt(d.ID, 10), hdr(), rec, nil); err != nil {
			return "", err
		}
		return "updated " + strconv.FormatInt(d.ID, 10), nil
	}
	return "", fmt.Errorf("%d A records hold %s: delete all but one at DNS Made Easy", len(cur.Data), r.Name)
}

// ---- DNSPod China (legacy API, login_token) ----

type dnspod struct{ rest }

type dpAnswer struct {
	Status struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
	Records []struct {
		ID    string `json:"id"`
		Value string `json:"value"`
		TTL   string `json:"ttl"`
	} `json:"records"`
	Record struct {
		ID json.Number `json:"id"`
	} `json:"record"`
}

const dpLine = "默认"

func (c *dnspod) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ",", 2, "ID,TOKEN")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	post := func(action string, kv url.Values) (dpAnswer, error) {
		kv.Set("login_token", ps[0]+","+ps[1])
		kv.Set("format", "json")
		kv.Set("domain", r.Zone)
		code, resp, err := c.send(ctx, "POST", c.Base+"/"+action, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(kv.Encode()))
		var a dpAnswer
		if err != nil {
			return a, err
		}
		if code/100 != 2 {
			return a, c.httpError(code, resp)
		}
		if json.Unmarshal(resp, &a) != nil {
			return a, fmt.Errorf("the answer from DNSPod cannot be read")
		}
		return a, nil
	}
	a, err := post("Record.List", url.Values{"sub_domain": {rel}, "record_type": {"A"}})
	if err != nil {
		return "", err
	}
	if a.Status.Code != "1" && a.Status.Code != "10" { // 10: no records
		return "", fmt.Errorf("DNSPod answered %s: %s", a.Status.Code, snippet([]byte(a.Status.Message)))
	}
	ttl := strconv.Itoa(r.TTL)
	fields := url.Values{"sub_domain": {rel}, "record_type": {"A"}, "record_line": {dpLine}, "value": {r.IP}, "ttl": {ttl}}
	if a.Status.Code == "10" || len(a.Records) == 0 {
		if a, err = post("Record.Create", fields); err != nil {
			return "", err
		}
		if a.Status.Code != "1" {
			return "", fmt.Errorf("DNSPod answered %s: %s", a.Status.Code, snippet([]byte(a.Status.Message)))
		}
		return "created " + a.Record.ID.String(), nil
	}
	if len(a.Records) > 1 {
		return "", fmt.Errorf("%d A records hold %s: delete all but one at DNSPod", len(a.Records), r.Name)
	}
	rc := a.Records[0]
	if rc.Value == r.IP && rc.TTL == ttl {
		return "already " + r.IP, nil
	}
	fields.Set("record_id", rc.ID)
	if a, err = post("Record.Modify", fields); err != nil {
		return "", err
	}
	if a.Status.Code != "1" {
		return "", fmt.Errorf("DNSPod answered %s: %s", a.Status.Code, snippet([]byte(a.Status.Message)))
	}
	return "updated " + rc.ID, nil
}

// ---- netcup (CCP JSON API) ----

type netcup struct{ rest }

type ncAnswer struct {
	Status       string          `json:"status"`
	ShortMessage string          `json:"shortmessage"`
	LongMessage  string          `json:"longmessage"`
	Data         json.RawMessage `json:"responsedata"`
}

func (c *netcup) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 3, "CUSTOMERNUMBER:APIKEY:APIPASSWORD")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	do := func(action string, param map[string]any) (json.RawMessage, error) {
		var a ncAnswer
		if _, err := c.call(ctx, "POST", c.Base+"/run/webservice/servers/endpoint.php?JSON", nil, map[string]any{"action": action, "param": param}, &a); err != nil {
			return nil, err
		}
		if a.Status != "success" {
			return nil, fmt.Errorf("netcup answered %s: %s", action, snippet([]byte(a.ShortMessage+" "+a.LongMessage)))
		}
		return a.Data, nil
	}
	d, err := do("login", map[string]any{"customernumber": ps[0], "apikey": ps[1], "apipassword": ps[2]})
	if err != nil {
		return "", err
	}
	var sess struct {
		ID string `json:"apisessionid"`
	}
	if json.Unmarshal(d, &sess) != nil || sess.ID == "" {
		return "", fmt.Errorf("netcup gave no session")
	}
	auth := func(extra map[string]any) map[string]any {
		m := map[string]any{"customernumber": ps[0], "apikey": ps[1], "apisessionid": sess.ID}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	defer func() { _, _ = do("logout", auth(nil)) }()
	d, err = do("infoDnsRecords", auth(map[string]any{"domainname": r.Zone}))
	if err != nil {
		return "", err
	}
	var info struct {
		Records []struct {
			ID          string `json:"id"`
			Hostname    string `json:"hostname"`
			Type        string `json:"type"`
			Priority    string `json:"priority"`
			Destination string `json:"destination"`
		} `json:"dnsrecords"`
	}
	if json.Unmarshal(d, &info) != nil {
		return "", fmt.Errorf("the answer from netcup cannot be read")
	}
	var set []map[string]any
	for _, rc := range info.Records {
		if rc.Type == "A" && rc.Hostname == rel {
			if rc.Destination == r.IP {
				return "already " + r.IP, nil
			}
			set = append(set, map[string]any{"id": rc.ID, "hostname": rc.Hostname, "type": "A", "priority": rc.Priority, "destination": r.IP, "deleterecord": false})
		}
	}
	verb := "updated"
	if len(set) == 0 {
		verb = "created"
		set = append(set, map[string]any{"hostname": rel, "type": "A", "destination": r.IP, "deleterecord": false})
	} else if len(set) > 1 {
		return "", fmt.Errorf("%d A records hold %s: delete all but one at netcup", len(set), r.Name)
	}
	if _, err := do("updateDnsRecords", auth(map[string]any{"domainname": r.Zone, "dnsrecordset": map[string]any{"dnsrecords": set}})); err != nil {
		return "", err
	}
	return verb + " " + rel, nil
}

// ---- Azure DNS (Resource Manager, api-version 2018-05-01) ----

type azure struct {
	rest
	Login string // the token endpoint's base
}

const azureAPIVersion = "2018-05-01"

func (c *azure) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 3, "TENANT:CLIENTID:CLIENTSECRET")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {ps[1]}, "client_secret": {ps[2]}, "scope": {"https://management.azure.com/.default"}}
	code, resp, err := c.send(ctx, "POST", c.Login+"/"+esc(ps[0])+"/oauth2/v2.0/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	if err != nil {
		return "", err
	}
	var tok struct {
		Access string `json:"access_token"`
		Desc   string `json:"error_description"`
	}
	_ = json.Unmarshal(resp, &tok)
	if code/100 != 2 || tok.Access == "" {
		d := tok.Desc
		if i := strings.IndexAny(d, "\r\n"); i >= 0 {
			d = d[:i]
		}
		return "", fmt.Errorf("%s refused the sign-in (HTTP %d): %s", c.Label, code, snippet([]byte(d)))
	}
	h := map[string]string{"Authorization": "Bearer " + tok.Access}
	u := c.Base + "/subscriptions/" + esc(r.Opt["subscription"]) + "/resourceGroups/" + esc(r.Opt["resource_group"]) +
		"/providers/Microsoft.Network/dnsZones/" + esc(r.Zone) + "/A/" + esc(rel) + "?api-version=" + azureAPIVersion
	var cur struct {
		Properties struct {
			TTL int `json:"TTL"`
			A   []struct {
				IP string `json:"ipv4Address"`
			} `json:"ARecords"`
		} `json:"properties"`
	}
	code, err = c.call(ctx, "GET", u, h, nil, &cur, 404)
	if err != nil {
		return "", err
	}
	if p := cur.Properties; code == 200 && len(p.A) == 1 && p.A[0].IP == r.IP && p.TTL == r.TTL {
		return "already " + r.IP, nil
	}
	body := map[string]any{"properties": map[string]any{"TTL": r.TTL, "ARecords": []map[string]string{{"ipv4Address": r.IP}}}}
	if _, err := c.call(ctx, "PUT", u, h, body, nil); err != nil {
		return "", err
	}
	if code == 404 {
		return "created " + rel, nil
	}
	return "updated " + rel, nil
}

func init() {
	zname := "the domain, for example example.com"
	register(&Spec{Name: "nfsn", Label: "NearlyFreeSpeech.NET", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at NearlyFreeSpeech.NET, for example example.com", TTLMin: 180, Secret: "LOGIN:APIKEY",
		API: "NearlyFreeSpeech.NET API (POST /dns/{domain}/replaceRR, X-NFSN-Authentication signed with SHA-1)",
		New: func() Client {
			return &nfsn{rest: newRest("NearlyFreeSpeech.NET", "https://api.nearlyfreespeech.net"), Now: time.Now, Salt: randomSalt}
		}})
	register(&Spec{Name: "dnsmadeeasy", Label: "DNS Made Easy", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at DNS Made Easy, " + zname, Secret: "APIKEY:SECRETKEY",
		API: "DNS Made Easy REST API V2.0 (/V2.0/dns/managed, HMAC-SHA1 of the request date)",
		New: func() Client {
			return &dnsMadeEasy{rest: newRest("DNS Made Easy", "https://api.dnsmadeeasy.com"), Now: time.Now}
		}})
	register(&Spec{Name: "dnspodcn", Label: "DNSPod", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at DNSPod (dnspod.cn), " + zname, TTLMin: 600, Secret: "ID,TOKEN of an API token",
		API: "DNSPod legacy API (https://dnsapi.cn Record.List, Record.Create, Record.Modify with login_token), default line", New: func() Client { return &dnspod{newRest("DNSPod", "https://dnsapi.cn")} }})
	register(&Spec{Name: "netcup", Label: "netcup", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at netcup, " + zname, Secret: "CUSTOMERNUMBER:APIKEY:APIPASSWORD (the TTL is the zone's: it is not set)",
		API: "netcup CCP JSON API (login, infoDnsRecords, updateDnsRecords, logout)", New: func() Client { return &netcup{newRest("netcup", "https://ccp.netcup.net")} }})
	register(&Spec{Name: "azure", Label: "Azure DNS", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the DNS zone's name, for example example.com",
		Options: []Opt{{Key: "subscription", Required: true, Help: "the subscription id"}, {Key: "resource_group", Required: true, Help: "the resource group of the DNS zone"}},
		TTLMin:  1, Secret: "TENANT:CLIENTID:CLIENTSECRET of a service principal with DNS Zone Contributor on the zone",
		API: "Azure Resource Manager, Microsoft.Network dnsZones, api-version 2018-05-01; token from the Microsoft identity platform v2.0 (client credentials)",
		New: func() Client {
			return &azure{rest: newRest("Azure DNS", "https://management.azure.com"), Login: "https://login.microsoftonline.com"}
		}})
}
