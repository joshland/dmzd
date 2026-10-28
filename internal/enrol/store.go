// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Store is the request directory /var/lib/dmz/vpn/requests (R-ENR-7): one file `<name>.req.json` per pending request. Read returns an error
// satisfying errors.Is(err, fs.ErrNotExist) when there is none. Names lists the names of the files that end in `.req.json`. Write is atomic
// with mode 0600 (the caller's concern); Remove ignores a missing file.
type Store interface {
	Read(name string) ([]byte, error)
	Names() ([]string, error)
	Write(name string, data []byte) error
	Remove(name string) error
}

// ClampCreated counts a future `created` from now, so that it cannot extend the life of a request (R-ENR-3, R-ENR-7).
func ClampCreated(r Request, now int64) Request {
	if r.Created > now {
		r.Created = now
	}
	return r
}

// Expired reports a request older than seven days (R-ENR-3).
func Expired(r Request, now int64) bool { return now-r.Created > RequestTTL }

// MarshalStored is the content of a request file (R-ENR-7): the fields in the order v, name, public_key, created, tunnel, comment as JSON with
// indent 1 and a trailing newline. It is also the pending file of the client (R-ENR-10).
func MarshalStored(r Request) []byte {
	l := []string{" \"v\": 1", " \"name\": " + jsonQuote(r.Name), " \"public_key\": " + jsonQuote(r.PublicKey),
		" \"created\": " + strconv.FormatInt(r.Created, 10)}
	if r.Tunnel != "" {
		l = append(l, " \"tunnel\": "+jsonQuote(r.Tunnel))
	}
	if r.Comment != "" {
		l = append(l, " \"comment\": "+jsonQuote(r.Comment))
	}
	return []byte("{\n" + strings.Join(l, ",\n") + "\n}\n")
}

// ParseStored reads a request file through the same field validation as a blob (R-ENR-7). The error is the cause; the caller wraps it as
// `request '<name>' is corrupt: <cause>`.
func ParseStored(data []byte) (Request, error) {
	v, err := parseJSON(string(data))
	if err != nil {
		return Request{}, errors.New("not valid JSON")
	}
	o, ok := v.(*jobj)
	if !ok {
		return Request{}, errors.New("not an object")
	}
	for _, k := range []string{"name", "public_key", "created"} {
		if _, ok := o.m[k]; !ok {
			return Request{}, fmt.Errorf("'%s'", k)
		}
	}
	return requestFromValues(o.m["name"], o.m["public_key"], o.m["created"], o.m["tunnel"], o.m["comment"])
}

// LoadRequest loads a pending request (R-ENR-7), clamped, with the errors of the formula. An expired one is an error unless allowExpired.
func LoadRequest(st Store, name string, now int64, allowExpired bool) (Request, error) {
	if _, err := ValidateName(name); err != nil {
		return Request{}, err
	}
	data, err := st.Read(name)
	if errors.Is(err, fs.ErrNotExist) {
		return Request{}, fmt.Errorf("no pending request '%s' (see `dmzctl vpn request list`)", name)
	}
	if err != nil {
		return Request{}, err
	}
	r, err := ParseStored(data)
	if err != nil {
		return Request{}, fmt.Errorf("request '%s' is corrupt: %w", name, err)
	}
	r = ClampCreated(r, now)
	if !allowExpired && Expired(r, now) {
		return Request{}, fmt.Errorf("request '%s' expired (older than 7 days); ask the client to send a new one", name)
	}
	return r, nil
}

// ListRequests returns the pending requests sorted by file name: corrupt files are skipped, expired ones skipped and, with purge, deleted
// (R-ENR-7).
func ListRequests(st Store, now int64, purge bool) ([]Request, error) {
	names, err := st.Names()
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []Request
	for _, n := range names {
		r, err := LoadRequest(st, n, now, true)
		if err != nil {
			continue
		}
		if Expired(r, now) {
			if purge {
				_ = st.Remove(n)
			}
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// CheckUnique is the uniqueness check against the configured peers (R-ENR-7, R-ENR-8 step 1): the name, then the key.
func CheckUnique(m *model.Model, r Request) error {
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.Name == r.Name {
				return fmt.Errorf("a peer named '%s' already exists", r.Name)
			}
		}
	}
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.PublicKey == r.PublicKey {
				return fmt.Errorf("public key already registered to peer '%s'", p.Name)
			}
		}
	}
	return nil
}

// StoreRequest is what importing or adding a request does (R-ENR-7): it refuses, in this order, an expired request, a configured peer of the
// same name or key, a pending file of the same name and a pending request with the same key; else it stores the clamped request. The warning
// is non-empty when the requested tunnel is not in the config (the caller prints it on stderr).
func StoreRequest(st Store, m *model.Model, r Request, now int64) (stored Request, warning string, err error) {
	if Expired(r, now) {
		return r, "", errors.New("request is older than 7 days; ask the client to send a new one")
	}
	if err := CheckUnique(m, r); err != nil {
		return r, "", err
	}
	if _, err := st.Read(r.Name); err == nil {
		return r, "", fmt.Errorf("a request named '%s' is already pending (`dmzctl vpn request deny %s` to discard it)", r.Name, r.Name)
	}
	others, err := ListRequests(st, now, false)
	if err != nil {
		return r, "", err
	}
	for _, o := range others {
		if o.PublicKey == r.PublicKey {
			return r, "", fmt.Errorf("same public key is already in pending request '%s'", o.Name)
		}
	}
	if r.Tunnel != "" && m.Tunnel(r.Tunnel) == nil {
		warning = fmt.Sprintf("warning: tunnel '%s' is not in the config; choose one with approve --tunnel", r.Tunnel)
	}
	r = ClampCreated(r, now)
	if err := st.Write(r.Name, MarshalStored(r)); err != nil {
		return r, warning, err
	}
	return r, warning, nil
}
