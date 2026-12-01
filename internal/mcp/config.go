// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/remote"
)

// Config is ~/.config/dmz/mcp.json (or $DMZ_MCP_CONFIG). It names where dmzd is and which token files to read; it never holds a
// token itself (R-AI-2). The file must be mode 0600 and owned by the user (R-AI-2).
type Config struct {
	URL        string `json:"url"`         // https://host:port of the dmzd API (or empty with a socket)
	Socket     string `json:"socket"`      // the unix socket of the API
	CertSHA256 string `json:"cert_sha256"` // the pin of the API's certificate (hex SHA-256 of the leaf)
	// CAFile is the pair CA certificate (PEM, R-API-22, Q-SEC-6): a certificate it issued for the URL's host is accepted without the pin, so a
	// renewed certificate, the other node and the VIP need no new pin; cert_sha256 stays the fallback.
	CAFile         string `json:"ca_file,omitempty"`
	Host           string `json:"host"`             // [user@]host[:port]: reach dmzd over SSH (Q-REMOTE-1, docs/admin/REMOTE.md); no token, the key's scope applies
	Identity       string `json:"identity"`         // optional ssh key file for host (a path; the key stays with the user)
	TokenFile      string `json:"token_file"`       // a plan-scope token (read, plan)
	ApplyTokenFile string `json:"apply_token_file"` // an apply-scope token; only with AllowApply
	AllowApply     bool   `json:"allow_apply"`      // enables dmz_apply, dmz_confirm and dmz_rollback
	// CaptureTokenFile is a capture-scope token (R-AI-13, Q-AI-2); only with AllowCapture, which enables dmz_capture.
	CaptureTokenFile string `json:"capture_token_file,omitempty"`
	AllowCapture     bool   `json:"allow_capture,omitempty"`

	// Prometheus and Grafana that watch the box (R-AI-9): read-only, for trends; their token files follow the same rule as token_file.
	Prometheus *Endpoint `json:"prometheus,omitempty"`
	Grafana    *Endpoint `json:"grafana,omitempty"`

	// Path is the file the config was read from ("" when there is none).
	Path string `json:"-"`
}

var pinRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Endpoint is a Prometheus or Grafana server: its base URL, an optional bearer token file and an optional CA file (PEM) for a private certificate.
type Endpoint struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file,omitempty"`
	CAFile    string `json:"ca_file,omitempty"`
}

// ApplyEnabled reports whether the apply tools are offered (allow_apply and an apply token file).
func (c *Config) ApplyEnabled() bool {
	return c != nil && c.AllowApply && (c.ApplyTokenFile != "" || c.Host != "")
}

// CaptureEnabled reports whether dmz_capture is offered (allow_capture and a capture token file, R-AI-13).
func (c *Config) CaptureEnabled() bool {
	return c != nil && c.AllowCapture && (c.CaptureTokenFile != "" || c.Host != "")
}

// DefaultConfigPath is $DMZ_MCP_CONFIG, or ~/.config/dmz/mcp.json.
func DefaultConfigPath() (string, error) {
	if p := os.Getenv("DMZ_MCP_CONFIG"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "dmz", "mcp.json"), nil
}

// LoadDefaultConfig loads the default config file. A missing file is fine: the local tools still work.
func LoadDefaultConfig() (*Config, error) {
	p, err := DefaultConfigPath()
	if err != nil {
		return nil, err
	}
	return LoadConfig(p)
}

// LoadConfig reads and checks the config at path. A missing file gives an empty config. The error names the file and the rule,
// never a value.
func LoadConfig(path string) (*Config, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	if err := checkPrivateFile(path, fi, "the config"); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON for dmz-mcp (see docs/admin/MCP.md)", path)
	}
	c.Path = path
	c.TokenFile = expandHome(c.TokenFile)
	c.ApplyTokenFile = expandHome(c.ApplyTokenFile)
	c.CaptureTokenFile = expandHome(c.CaptureTokenFile)
	c.Socket = expandHome(c.Socket)
	c.Identity = expandHome(c.Identity)
	c.CAFile = expandHome(c.CAFile)
	for _, e := range []*Endpoint{c.Prometheus, c.Grafana} {
		if e != nil {
			e.TokenFile, e.CAFile, e.URL = expandHome(e.TokenFile), expandHome(e.CAFile), strings.TrimRight(e.URL, "/")
		}
	}
	if err := c.check(path); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) check(path string) error {
	if n := b2i(c.URL != "") + b2i(c.Socket != "") + b2i(c.Host != ""); n > 1 {
		return fmt.Errorf("%s: set url or socket or host, not both", path)
	}
	if c.Host != "" {
		if _, _, err := remote.ParseHost(c.Host); err != nil {
			return fmt.Errorf("%s: host: %v", path, err)
		}
	}
	for name, e := range map[string]*Endpoint{"prometheus": c.Prometheus, "grafana": c.Grafana} {
		if e != nil && !strings.HasPrefix(e.URL, "https://") && !strings.HasPrefix(e.URL, "http://") {
			return fmt.Errorf("%s: %s.url must start with http:// or https://", path, name)
		}
	}
	if c.URL != "" {
		if !strings.HasPrefix(c.URL, "https://") {
			return fmt.Errorf("%s: url must start with https://", path)
		}
		if !pinRe.MatchString(c.CertSHA256) && (c.CAFile == "" || c.CertSHA256 != "") {
			return fmt.Errorf("%s: cert_sha256 must be the 64 hex characters of the API certificate's SHA-256 (or give ca_file, the pair CA)", path)
		}
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// checkPrivateFile refuses a file that is not a regular file, not owned by the user, or readable by group or others (R-AI-2).
func checkPrivateFile(path string, fi fs.FileInfo, what string) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s (%s) must be a regular file, not a symlink", what, path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s (%s) must be a regular file", what, path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s (%s) must be mode 0600: run chmod 600 %s", what, path, path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s (%s) must belong to the user who runs dmz-mcp", what, path)
	}
	return nil
}

// readToken reads a token file at call time (R-AI-2): trimmed, held in memory, and remembered for the redaction filter.
func (s *Server) readToken(path, setting string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is not set in the dmz-mcp config", setting)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("cannot read the token file %s", path)
	}
	if err := checkPrivateFile(path, fi, "the token file"); err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4096 {
		return "", fmt.Errorf("cannot read the token file %s", path)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("the token file %s is empty", path)
	}
	s.mu.Lock()
	s.seen[tok] = true
	s.mu.Unlock()
	return tok, nil
}

// expandHome replaces a leading ~ with the home directory.
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~"))
}
