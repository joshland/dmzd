// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The provider REST APIs (R-DNS-34): find the A record of the name, compare, create or replace it. Credentials come from the secret file and travel
// only in the headers or body the provider's documentation names.

type rest struct{ base }

func newRest(label, endpoint string) rest { return rest{newBase(label, endpoint)} }

// call is one JSON request: body (when not nil) is marshalled, out (when not nil) is filled from a 2xx answer. A status in ok is no error; the
// status is returned either way.
func (c *rest) call(ctx context.Context, method, u string, hdr map[string]string, body, out any, ok ...int) (int, error) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
		if hdr == nil {
			hdr = map[string]string{}
		}
		hdr["Content-Type"] = "application/json"
	}
	code, resp, err := c.send(ctx, method, u, hdr, b)
	if err != nil {
		return 0, err
	}
	for _, o := range ok {
		if code == o {
			if out != nil && len(resp) > 0 {
				_ = json.Unmarshal(resp, out) // an answer the caller reads whatever its status
			}
			return code, nil
		}
	}
	if code/100 != 2 {
		return code, c.httpError(code, resp)
	}
	if out != nil && len(resp) > 0 {
		if err := json.Unmarshal(resp, out); err != nil {
			return code, fmt.Errorf("the answer from %s cannot be read", c.Label)
		}
	}
	return code, nil
}

func checkZoneName(name, zone string) error {
	_, err := relName(name, zone)
	return err
}

// ---- DigitalOcean (API v2) ----

type digitalOcean struct{ rest }

func (c *digitalOcean) Update(ctx context.Context, r Request) (string, error) {
	tok, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "Bearer " + tok}
	recs := c.Base + "/v2/domains/" + esc(r.Zone) + "/records"
	var list struct {
		Records []struct {
			ID   int64  `json:"id"`
			Data string `json:"data"`
			TTL  int    `json:"ttl"`
		} `json:"domain_records"`
	}
	if _, err := c.call(ctx, "GET", recs+"?"+url.Values{"type": {"A"}, "name": {r.Name}, "per_page": {"200"}}.Encode(), h, nil, &list); err != nil {
		return "", err
	}
	switch len(list.Records) {
	case 0:
		var out struct {
			Record struct {
				ID int64 `json:"id"`
			} `json:"domain_record"`
		}
		if _, err := c.call(ctx, "POST", recs, h, map[string]any{"type": "A", "name": rel, "data": r.IP, "ttl": r.TTL}, &out); err != nil {
			return "", err
		}
		return "created " + strconv.FormatInt(out.Record.ID, 10), nil
	case 1:
		if rc := list.Records[0]; rc.Data == r.IP && rc.TTL == r.TTL {
			return "already " + r.IP, nil
		}
		id := strconv.FormatInt(list.Records[0].ID, 10)
		if _, err := c.call(ctx, "PUT", recs+"/"+id, h, map[string]any{"data": r.IP, "ttl": r.TTL}, nil); err != nil {
			return "", err
		}
		return "updated " + id, nil
	}
	return "", fmt.Errorf("%d A records hold %s in the domain: delete all but one at DigitalOcean", len(list.Records), r.Name)
}

// ---- Gandi LiveDNS (API v5) ----

type gandi struct{ rest }

func (c *gandi) Update(ctx context.Context, r Request) (string, error) {
	tok, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "Bearer " + tok}
	u := c.Base + "/v5/livedns/domains/" + esc(r.Zone) + "/records/" + esc(rel) + "/A"
	var cur struct {
		Values []string `json:"rrset_values"`
		TTL    int      `json:"rrset_ttl"`
	}
	code, err := c.call(ctx, "GET", u, h, nil, &cur, 404)
	if err != nil {
		return "", err
	}
	if code == 200 && len(cur.Values) == 1 && cur.Values[0] == r.IP && cur.TTL == r.TTL {
		return "already " + r.IP, nil
	}
	if _, err := c.call(ctx, "PUT", u, h, map[string]any{"rrset_values": []string{r.IP}, "rrset_ttl": r.TTL}, nil); err != nil {
		return "", err
	}
	if code == 404 {
		return "created " + rel, nil
	}
	return "updated " + rel, nil
}

// ---- Hetzner (Cloud API, DNS zones and RRSets) ----

type hetzner struct{ rest }

func (c *hetzner) Update(ctx context.Context, r Request) (string, error) {
	tok, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "Bearer " + tok}
	zone := c.Base + "/v1/zones/" + esc(r.Zone) + "/rrsets"
	one := c.rrsetURL(zone, rel)
	var cur struct {
		RRSet struct {
			TTL     *int `json:"ttl"`
			Records []struct {
				Value string `json:"value"`
			} `json:"records"`
		} `json:"rrset"`
	}
	code, err := c.call(ctx, "GET", one, h, nil, &cur, 404)
	if err != nil {
		return "", err
	}
	recs := []map[string]string{{"value": r.IP}}
	if code == 404 {
		if _, err := c.call(ctx, "POST", zone, h, map[string]any{"name": rel, "type": "A", "ttl": r.TTL, "records": recs}, nil); err != nil {
			return "", err
		}
		return "created " + rel, nil
	}
	rr := cur.RRSet
	sameIP := len(rr.Records) == 1 && rr.Records[0].Value == r.IP
	sameTTL := rr.TTL != nil && *rr.TTL == r.TTL
	if sameIP && sameTTL {
		return "already " + r.IP, nil
	}
	if !sameIP {
		if _, err := c.call(ctx, "POST", one+"/actions/set_records", h, map[string]any{"records": recs}, nil); err != nil {
			return "", err
		}
	}
	if !sameTTL {
		if _, err := c.call(ctx, "POST", one+"/actions/change_ttl", h, map[string]any{"ttl": r.TTL}, nil); err != nil {
			return "", err
		}
	}
	return "updated " + rel, nil
}

func (c *hetzner) rrsetURL(zone, rel string) string { return zone + "/" + esc(rel) + "/A" }

// ---- Porkbun (API v3) ----

type porkbun struct{ rest }

type pbAnswer struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Records []struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		TTL     string `json:"ttl"`
	} `json:"records"`
}

func (c *porkbun) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 2, "APIKEY:SECRETAPIKEY")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	sub := rel
	if rel == "@" {
		sub = ""
	}
	auth := map[string]any{"apikey": ps[0], "secretapikey": ps[1]}
	with := func(kv map[string]any) map[string]any {
		for k, v := range auth {
			kv[k] = v
		}
		return kv
	}
	path := "/" + esc(r.Zone) + "/A"
	if sub != "" {
		path += "/" + esc(sub)
	}
	var st pbAnswer
	bad := func() error { return fmt.Errorf("%s answered %s: %s", c.Label, st.Status, snippet([]byte(st.Message))) }
	if _, err := c.call(ctx, "POST", c.Base+"/api/json/v3/dns/retrieveByNameType"+path, nil, with(map[string]any{}), &st, 400, 401, 403, 404); err != nil {
		return "", err
	}
	if st.Status != "SUCCESS" {
		return "", bad()
	}
	ttl := strconv.Itoa(r.TTL)
	switch len(st.Records) {
	case 0:
		st = pbAnswer{}
		if _, err := c.call(ctx, "POST", c.Base+"/api/json/v3/dns/create/"+esc(r.Zone), nil,
			with(map[string]any{"name": sub, "type": "A", "content": r.IP, "ttl": ttl}), &st, 400, 401, 403); err != nil {
			return "", err
		}
		if st.Status != "SUCCESS" {
			return "", bad()
		}
		return "created " + rel, nil
	case 1:
		if rc := st.Records[0]; rc.Content == r.IP && rc.TTL == ttl {
			return "already " + r.IP, nil
		}
		st.Status = ""
		if _, err := c.call(ctx, "POST", c.Base+"/api/json/v3/dns/editByNameType"+path, nil, with(map[string]any{"content": r.IP, "ttl": ttl}), &st, 400, 401, 403); err != nil {
			return "", err
		}
		if st.Status != "SUCCESS" {
			return "", bad()
		}
		return "updated " + rel, nil
	}
	return "", fmt.Errorf("%d A records hold %s: delete all but one at Porkbun", len(st.Records), r.Name)
}

// ---- GoDaddy (API v1) ----

type godaddy struct{ rest }

func (c *godaddy) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 2, "KEY:SECRET")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "sso-key " + ps[0] + ":" + ps[1], "Accept": "application/json"}
	u := c.Base + "/v1/domains/" + esc(r.Zone) + "/records/A/" + esc(rel)
	var cur []struct {
		Data string `json:"data"`
		TTL  int    `json:"ttl"`
	}
	if _, err := c.call(ctx, "GET", u, h, nil, &cur); err != nil {
		return "", err
	}
	if len(cur) == 1 && cur[0].Data == r.IP && cur[0].TTL == r.TTL {
		return "already " + r.IP, nil
	}
	if _, err := c.call(ctx, "PUT", u, h, []map[string]any{{"data": r.IP, "ttl": r.TTL}}, nil); err != nil {
		return "", err
	}
	if len(cur) == 0 {
		return "created " + rel, nil
	}
	return "updated " + rel, nil
}

// ---- IONOS (DNS API v1) ----

type ionos struct{ rest }

func (c *ionos) Update(ctx context.Context, r Request) (string, error) {
	key, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	h := map[string]string{"X-API-Key": key, "Accept": "application/json"}
	zone := r.Zone
	if zone == "" {
		var zs []struct{ ID, Name, Type string }
		if _, err := c.call(ctx, "GET", c.Base+"/dns/v1/zones", h, nil, &zs); err != nil {
			return "", err
		}
		best := ""
		for _, z := range zs {
			if (r.Name == z.Name || strings.HasSuffix(r.Name, "."+z.Name)) && len(z.Name) > len(best) {
				best, zone = z.Name, z.ID
			}
		}
		if best == "" {
			return "", fmt.Errorf("no IONOS zone of this key holds %s: set its id as `zone`", r.Name)
		}
	}
	var cur struct {
		Records []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
		} `json:"records"`
	}
	zu := c.Base + "/dns/v1/zones/" + esc(zone)
	if _, err := c.call(ctx, "GET", zu+"?"+url.Values{"recordName": {r.Name}, "recordType": {"A"}}.Encode(), h, nil, &cur); err != nil {
		return "", err
	}
	switch len(cur.Records) {
	case 0:
		if _, err := c.call(ctx, "POST", zu+"/records", h, []map[string]any{{"name": r.Name, "type": "A", "content": r.IP, "ttl": r.TTL, "prio": 0, "disabled": false}}, nil); err != nil {
			return "", err
		}
		return "created " + r.Name, nil
	case 1:
		rc := cur.Records[0]
		if rc.Content == r.IP && rc.TTL == r.TTL {
			return "already " + r.IP, nil
		}
		if _, err := c.call(ctx, "PUT", zu+"/records/"+esc(rc.ID), h, map[string]any{"content": r.IP, "ttl": r.TTL, "prio": 0, "disabled": false}, nil); err != nil {
			return "", err
		}
		return "updated " + rc.ID, nil
	}
	return "", fmt.Errorf("%d A records hold %s: delete all but one at IONOS", len(cur.Records), r.Name)
}

// ---- Domeneshop (API v0) ----

type domeneshop struct{ rest }

func (c *domeneshop) Update(ctx context.Context, r Request) (string, error) {
	ps, err := secretParts(r.Secret, ":", 2, "TOKEN:SECRET")
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "Basic " + b64(ps[0]+":"+ps[1]), "Accept": "application/json"}
	var ds []struct {
		ID     int    `json:"id"`
		Domain string `json:"domain"`
	}
	if _, err := c.call(ctx, "GET", c.Base+"/v0/domains?"+url.Values{"domain": {r.Zone}}.Encode(), h, nil, &ds); err != nil {
		return "", err
	}
	id := 0
	for _, d := range ds {
		if strings.EqualFold(d.Domain, r.Zone) {
			id = d.ID
		}
	}
	if id == 0 {
		return "", fmt.Errorf("the domain %s is not one of this token's Domeneshop domains", r.Zone)
	}
	du := c.Base + "/v0/domains/" + strconv.Itoa(id) + "/dns"
	var cur []struct {
		ID   int    `json:"id"`
		Data string `json:"data"`
		TTL  int    `json:"ttl"`
	}
	if _, err := c.call(ctx, "GET", du+"?"+url.Values{"host": {rel}, "type": {"A"}}.Encode(), h, nil, &cur); err != nil {
		return "", err
	}
	body := map[string]any{"host": rel, "type": "A", "data": r.IP, "ttl": r.TTL}
	switch len(cur) {
	case 0:
		if _, err := c.call(ctx, "POST", du, h, body, nil); err != nil {
			return "", err
		}
		return "created " + rel, nil
	case 1:
		if cur[0].Data == r.IP && cur[0].TTL == r.TTL {
			return "already " + r.IP, nil
		}
		if _, err := c.call(ctx, "PUT", du+"/"+strconv.Itoa(cur[0].ID), h, body, nil); err != nil {
			return "", err
		}
		return "updated " + strconv.Itoa(cur[0].ID), nil
	}
	return "", fmt.Errorf("%d A records hold %s: delete all but one at Domeneshop", len(cur), r.Name)
}

// ---- Hostinger (DNS API v1) ----

type hostinger struct{ rest }

func (c *hostinger) Update(ctx context.Context, r Request) (string, error) {
	tok, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	rel, err := relName(r.Name, r.Zone)
	if err != nil {
		return "", err
	}
	h := map[string]string{"Authorization": "Bearer " + tok, "Accept": "application/json"}
	u := c.Base + "/api/dns/v1/zones/" + esc(r.Zone)
	var cur []struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		TTL     int    `json:"ttl"`
		Records []struct {
			Content string `json:"content"`
		} `json:"records"`
	}
	if _, err := c.call(ctx, "GET", u, h, nil, &cur); err != nil {
		return "", err
	}
	found := false
	for _, s := range cur {
		if s.Type != "A" || s.Name != rel {
			continue
		}
		found = true
		if len(s.Records) == 1 && s.Records[0].Content == r.IP && s.TTL == r.TTL {
			return "already " + r.IP, nil
		}
	}
	body := map[string]any{"overwrite": true, "zone": []map[string]any{{"name": rel, "type": "A", "ttl": r.TTL, "records": []map[string]string{{"content": r.IP}}}}}
	if _, err := c.call(ctx, "PUT", u, h, body, nil); err != nil {
		return "", err
	}
	if !found {
		return "created " + rel, nil
	}
	return "updated " + rel, nil
}

// ---- PowerDNS (authoritative server HTTP API v1) ----

type powerdns struct{ rest }

func (c *powerdns) Update(ctx context.Context, r Request) (string, error) {
	key, err := secretToken(r.Secret)
	if err != nil {
		return "", err
	}
	if err := checkZoneName(r.Name, r.Zone); err != nil {
		return "", err
	}
	sid := r.Opt["server_id"]
	if sid == "" {
		sid = "localhost"
	}
	b := c.Base
	if b == "" {
		b = strings.TrimSuffix(r.Opt["server"], "/")
	}
	c.Label = "PowerDNS"
	body := map[string]any{"rrsets": []map[string]any{{"name": r.Name + ".", "type": "A", "ttl": r.TTL, "changetype": "REPLACE",
		"records": []map[string]any{{"content": r.IP, "disabled": false}}}}}
	if _, err := c.call(ctx, "PATCH", b+"/api/v1/servers/"+esc(sid)+"/zones/"+esc(r.Zone+"."), map[string]string{"X-API-Key": key}, body, nil, 204); err != nil {
		return "", err
	}
	return "replaced " + r.IP, nil
}

var pdnsServerRe = regexp.MustCompile(`^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)

func init() {
	zname := "the zone's name, for example example.com"
	register(&Spec{Name: "digitalocean", Label: "DigitalOcean", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at DigitalOcean, " + zname, Secret: "a personal access token with domain write scope",
		API: "DigitalOcean API v2 (/v2/domains/{domain}/records)", New: func() Client { return &digitalOcean{newRest("DigitalOcean", "https://api.digitalocean.com")} }})
	register(&Spec{Name: "gandi", Label: "Gandi", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at Gandi, " + zname, TTLMin: 300, Secret: "a personal access token (Bearer) with LiveDNS rights",
		API: "Gandi LiveDNS API v5 (/v5/livedns/domains/{fqdn}/records/{name}/A)", New: func() Client { return &gandi{newRest("Gandi", "https://api.gandi.net")} }})
	register(&Spec{Name: "hetzner", Label: "Hetzner", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the zone at Hetzner, " + zname, Secret: "an API token of the project (Cloud API)",
		API: "Hetzner Cloud API v1, DNS zones and RRSets (/v1/zones/{zone}/rrsets): written from the documented shape, the least certain of this family", New: func() Client { return &hetzner{newRest("Hetzner", "https://api.hetzner.cloud")} }})
	register(&Spec{Name: "porkbun", Label: "Porkbun", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at Porkbun (API access switched on), " + zname, TTLMin: 600, Secret: "APIKEY:SECRETAPIKEY",
		API: "Porkbun API v3 (/api/json/v3/dns/retrieveByNameType, create, editByNameType)", New: func() Client { return &porkbun{newRest("Porkbun", "https://api.porkbun.com")} }})
	register(&Spec{Name: "godaddy", Label: "GoDaddy", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at GoDaddy, " + zname, TTLMin: 600, Secret: "KEY:SECRET (a production API key)",
		API: "GoDaddy Domains API v1 (/v1/domains/{domain}/records/A/{name})", New: func() Client { return &godaddy{newRest("GoDaddy", "https://api.godaddy.com")} }})
	register(&Spec{Name: "ionos", Label: "IONOS", Family: "rest", Zone: ZoneOptional, ZoneHelp: "the zone id (a UUID) from the IONOS DNS API",
		ZoneRe: regexp.MustCompile(`^[0-9a-fA-F-]{8,40}$`), TTLMin: 60, Secret: "the API key, PUBLICPREFIX.SECRET",
		API: "IONOS DNS API v1 (/dns/v1/zones), IPv4 records", New: func() Client { return &ionos{newRest("IONOS", "https://api.hosting.ionos.com")} }})
	register(&Spec{Name: "domeneshop", Label: "Domeneshop", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at Domeneshop, " + zname, TTLMin: 60, Secret: "TOKEN:SECRET of an API credential",
		API: "Domeneshop API v0 (/v0/domains/{id}/dns), basic auth", New: func() Client { return &domeneshop{newRest("Domeneshop", "https://api.domeneshop.no")} }})
	register(&Spec{Name: "hostinger", Label: "Hostinger", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the domain at Hostinger, " + zname, Secret: "an API token",
		API: "Hostinger DNS API v1 (/api/dns/v1/zones/{domain}): written from the documented shape", New: func() Client { return &hostinger{newRest("Hostinger", "https://developers.hostinger.com")} }})
	register(&Spec{Name: "powerdns", Label: "PowerDNS", Family: "rest", Zone: ZoneRequired, ZoneHelp: "the zone served by that PowerDNS, " + zname,
		Options: []Opt{{Key: "server", Required: true, Help: "the API's base URL, for example https://pdns.example.org:8081", Placeholder: "https://SERVER:8081"}, {Key: "server_id", Help: "the server id (default localhost)"}},
		Secret:  "the API key (X-API-Key)", API: "PowerDNS Authoritative HTTP API v1 (PATCH /api/v1/servers/{id}/zones/{zone}, RRSet REPLACE)",
		Check: func(o map[string]string) string {
			if !pdnsServerRe.MatchString(o["server"]) {
				return "server must be an http:// or https:// base URL without a path, for example https://pdns.example.org:8081"
			}
			return ""
		}, New: func() Client { return &powerdns{newRest("PowerDNS", "")} }})
}
