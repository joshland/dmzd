// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// The client side of enrolment (R-ENR-10) as pure functions: where the state lives, what a request and an import do. The caller reads and
// writes the files (0700 directory, private.key 0600, public.key 0644, pending/<name>.json 0600, <tunnel>.conf 0600, each via <path>.tmp and
// rename) and runs wg.

// DefaultClientDir is the state directory when --dir is not given: /etc/dmz-client as root, else $XDG_CONFIG_HOME/dmz-client or
// ~/.config/dmz-client.
func DefaultClientDir(root bool, xdgConfigHome, home string) string {
	if root {
		return "/etc/dmz-client"
	}
	if xdgConfigHome == "" {
		xdgConfigHome = path.Join(home, ".config")
	}
	return path.Join(xdgConfigHome, "dmz-client")
}

// ClientFiles are the paths inside the state directory.
type ClientFiles struct{ Dir, Private, Public, PendingDir string }

// ClientPaths lays out the state directory.
func ClientPaths(dir string) ClientFiles {
	return ClientFiles{Dir: dir, Private: path.Join(dir, "private.key"), Public: path.Join(dir, "public.key"), PendingDir: path.Join(dir, "pending")}
}

// PendingPath is the pending request file of a name; ConfPath the wg-quick config of a tunnel.
func (c ClientFiles) PendingPath(name string) string { return path.Join(c.PendingDir, name+".json") }
func (c ClientFiles) ConfPath(tunnel string) string  { return path.Join(c.Dir, tunnel+".conf") }

// ClientInit generates the key pair of `dmz-client init`: the private key, the public key and its fingerprint.
func ClientInit(kg KeyGen) (priv, pub, fingerprint string, err error) {
	priv, err = kg.GenKey()
	if err != nil {
		return "", "", "", fmt.Errorf("wg genkey failed: %w", err)
	}
	priv = strings.TrimSpace(priv)
	pub, err = kg.PubKey(priv)
	if err != nil {
		return "", "", "", fmt.Errorf("wg pubkey failed: %w", err)
	}
	pub = strings.TrimSpace(pub)
	fingerprint, err = Fingerprint(pub)
	return priv, pub, fingerprint, err
}

// ClientRequest is `dmz-client request`: the request (created is not clamped), its blob and the pending file content. pub is the content of
// public.key, "" when there is none (the error then tells the user to run init).
func ClientRequest(dir, pub, name, tunnel, comment string, now int64) (req Request, blob string, pending []byte, err error) {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return req, "", nil, fmt.Errorf("no key in %s: run `dmz-client init` first", dir)
	}
	req, err = NewRequest(name, pub, tunnel, comment, now)
	if err != nil {
		return req, "", nil, err
	}
	return req, req.Encode(), MarshalStored(req), nil
}

// ImportInput is what `dmz-client import` has read: the response text, the state directory, the content of private.key and a lookup of the
// pending request file by name (nil, false when there is none). PubKey is `wg pubkey` of the private key.
type ImportInput struct {
	Dir        string
	Blob       string
	PrivateKey string // content of private.key, "" when absent
	Pending    func(name string) (data []byte, ok bool)
	PubKey     func(private string) (string, error)
}

// ImportResult is what to show, confirm and write: the response (for the summary and the fingerprint the human compares), the wg-quick
// config, the tunnel (the config is <dir>/<tunnel>.conf) and the pending file to delete once it is written.
type ImportResult struct {
	Response Response
	Config   string
	Full     bool // 0.0.0.0/0 among the routes: say that all traffic goes through the firewall
}

// ImportResponse is the checking half of `dmz-client import` (R-ENR-10), in the order of the spec: a key must exist, the response decodes, a
// pending request of that name exists, the tunnel matches when the request named one, and the current private key is the request's.
// The fingerprint confirmation (13) is the caller's, then it writes the config and deletes the pending file.
func ImportResponse(in ImportInput) (*ImportResult, error) {
	priv := strings.TrimSpace(in.PrivateKey)
	if priv == "" {
		return nil, fmt.Errorf("no key in %s: run `dmz-client init` first", in.Dir)
	}
	resp, err := DecodeResponse(in.Blob)
	if err != nil {
		return nil, err
	}
	data, ok := in.Pending(resp.Name)
	if !ok || strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("no pending request named '%s' in %s (was this response meant for another machine?)", resp.Name, in.Dir)
	}
	req, err := ParseStored(data)
	if err != nil {
		return nil, fmt.Errorf("pending request '%s' is corrupt: %w", resp.Name, err)
	}
	if req.Tunnel != "" && req.Tunnel != resp.Tunnel {
		return nil, fmt.Errorf("response is for tunnel '%s' but the request asked for '%s'", resp.Tunnel, req.Tunnel)
	}
	pub, err := in.PubKey(priv)
	if err != nil || strings.TrimSpace(pub) != req.PublicKey {
		return nil, errors.New("our key changed since the request was made; send a new request")
	}
	conf, err := WGQuickConfig(priv, resp)
	if err != nil {
		return nil, err
	}
	full := false
	for _, a := range resp.AllowedIPs {
		full = full || a == "0.0.0.0/0"
	}
	return &ImportResult{Response: resp, Config: conf, Full: full}, nil
}

// MatchFingerprint compares a --fingerprint value with the server's: surrounding whitespace is stripped and the case ignored.
func MatchFingerprint(given, server string) bool {
	return strings.ToUpper(strings.TrimSpace(given)) == server
}
