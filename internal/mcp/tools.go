// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/diagram"
	"git.ashbyte.com/Firewallers/dmzd/internal/features"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// tool is one MCP tool. Apply tools are listed only when the config enables them (R-AI-1).
type tool struct {
	Name        string
	Description string
	Schema      map[string]any
	Apply       bool
	Capture     bool // listed only when the config enables the capture (R-AI-13)
	run         func(s *Server, ctx context.Context, raw json.RawMessage) (string, error)
}

const yamlType = "application/yaml"
const jsonType = "application/json"

var sourceSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"config": map[string]any{"type": "string", "description": "the gateway.yml text. Secrets are never inline: use *_file keys. Give config or path, not both."},
		"path":   map[string]any{"type": "string", "description": "a gateway.yml on this host: under your home or the current directory, or /etc/dmz/gateway.yml. Secret files, symlinks to elsewhere and other /etc/dmz files are refused."},
	},
	"additionalProperties": false,
}

var allTools = []*tool{
	{
		Name:        "dmz_validate",
		Description: "Validate a gateway.yml locally and return the error list. Never changes anything, never touches the network, never reads a secret file and never returns the document.",
		Schema:      sourceSchema,
		run:         runValidate,
	},
	{
		Name: "dmz_render",
		Description: "Render the files a config would write, locally. Returns each file's path, size and mode, the secret-file paths it carries, and a digest of the rendered text. " +
			"Never returns file contents, never reads a secret file, never changes the host. The apply hash comes only from dmz_plan.",
		Schema: sourceSchema,
		run:    runRender,
	},
	{
		Name:        "dmz_diagram",
		Description: "The architecture of a config as Archify JSON (render it with the Archify skill). Local only. Never includes a secret or a secret file path, never changes anything.",
		Schema:      sourceSchema,
		run:         runDiagram,
	},
	{
		Name:        "dmz_features",
		Description: "Which features of the gateway a config uses and which it does not (configured, not_configured, declined), with a short suggestion for each unused high or medium weight feature, time and shaping first. Advice only. Local only. Never includes a secret, a secret file path or an address, never changes anything.",
		Schema:      sourceSchema,
		run:         runFeatures,
	},
	{
		Name: "dmz_secrets_check",
		Description: "List the secret files a config names (*_file keys) with their state: status, mode and size. Never opens or reads a secret file, never shows content. " +
			"Returns the commands the user must run in a terminal themselves; it never sets, generates or pastes a value.",
		Schema: sourceSchema,
		run:    runSecretsCheck,
	},
	{
		Name:        "dmz_status",
		Description: "The dmzd version and the apply that waits for its confirm, over the API (plan token). Never changes anything.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		run:         runStatus,
	},
	{
		Name: "dmz_test",
		Description: "The self-test of the running box (R-CLI-44, the same checks as dmzctl test), run by dmzd over the API (plan token): does the box do what its configuration says. " +
			"Read only, sends nothing to a third party. Optional check ids run only those; the result lists pass, fail or skip per check.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{"checks": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "check ids to run (default: all)"}}, "additionalProperties": false},
		run:    runTest,
	},
	{
		Name:        "dmz_get_config",
		Description: "The configuration document on the host, over the API (plan token). Read only. Secrets are never in it: secret files appear by path only.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		run:         runGetConfig,
	},
	{
		Name: "dmz_plan",
		Description: "The change plan of a config against the host, over the API (plan token). Changes nothing on the host, never applies. " +
			"Remembers the plan hash and the document for dmz_apply in this session. Without config, the document on the host is planned.",
		Schema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"config": map[string]any{"type": "string", "description": "the gateway.yml text (optional; secrets are never inline)"}},
			"additionalProperties": false,
		},
		run: runPlan,
	},
	{
		Name: "dmz_apply",
		Description: "Apply the plan whose hash the last dmz_plan of this session returned, under dmzd's rollback timer (apply token). " +
			"Refuses any other hash and any hash planned earlier. Never applies without a fresh dmz_plan. Keep it with dmz_confirm, undo it with dmz_rollback.",
		Schema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"plan_hash": map[string]any{"type": "string", "description": "the plan_hash of the last dmz_plan"}},
			"required":             []string{"plan_hash"},
			"additionalProperties": false,
		},
		Apply: true,
		run:   runApply,
	},
	{
		Name: "dmz_capture",
		Description: "One bounded, targeted packet capture on the firewall, run by dmzd (capture token): headers only, no payload, one at a time, at most 500 packets, 30 s and 128 bytes per packet. " +
			"Give an interface of the configuration and at least one host or port; the client never sends a tcpdump expression. The answer is the first 100 packets and the findings, " +
			"each with a hint (for example missing-nat: a private source leaving the WAN, see R-NAT-8 to R-NAT-10, dmzctl doctor, dmzctl conn nat-heal). The answer also holds the conntrack entries of the first flows (read-only: is the flow translated, is it unreplied) and findings such as dhcp-to-vip (DHCP sent to the VIP, R-DHCP-15) and inbound-not-forwarded (a missing port forward). Read the hints and follow them. " +
			"To follow one flow, capture BOTH sides: the LAN interface and then the WAN interface (direction out on the WAN), and compare what leaves with what arrives. " +
			"Capture only what the question needs: a capture sees other people's traffic.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"interface":   map[string]any{"type": "string", "description": "the WAN or a LAN interface of the configuration (for example wan0, lan0)"},
				"hosts":       map[string]any{"type": "array", "maxItems": 4, "items": map[string]any{"type": "string"}, "description": "up to 4 unicast IP addresses"},
				"ports":       map[string]any{"type": "array", "maxItems": 4, "items": map[string]any{"type": "integer"}, "description": "up to 4 ports (not with icmp)"},
				"protocol":    map[string]any{"type": "string", "enum": []string{"tcp", "udp", "icmp", "icmp6", "any"}, "description": "default any"},
				"direction":   map[string]any{"type": "string", "enum": []string{"in", "out", "both"}, "description": "default both; use out on the WAN to see what leaves"},
				"max_packets": map[string]any{"type": "integer", "maximum": 500, "description": "default 100"},
				"max_seconds": map[string]any{"type": "integer", "maximum": 30, "description": "default 10"},
				"snap_len":    map[string]any{"type": "integer", "maximum": 128, "description": "bytes per packet, default 96"},
			},
			"required":             []string{"interface"},
			"additionalProperties": false,
		},
		Capture: true,
		run:     runCapture,
	},
	{
		Name:        "dmz_confirm",
		Description: "Keep the pending applied configuration (apply token): cancels the rollback timer. Never confirms without a pending apply. Never applies anything.",
		Schema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"id": map[string]any{"type": "string", "description": "the apply id (optional: the apply of this session)"}},
			"additionalProperties": false,
		},
		Apply: true,
		run:   runConfirm,
	},
	{
		Name:        "dmz_rollback",
		Description: "Restore the state before the pending apply (apply token). Never applies anything and never changes the configuration file.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		Apply:       true,
		run:         runRollback,
	},
}

// source returns the config text of a tool call: the text itself, or the file a path names (screened as well).
func (s *Server) source(raw json.RawMessage) (text, origin string, err error) {
	var a struct {
		Config *string `json:"config"`
		Path   *string `json:"path"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", "", errors.New("the arguments must be a JSON object")
	}
	switch {
	case a.Config != nil && a.Path != nil:
		return "", "", errors.New("give config or path, not both")
	case a.Config != nil:
		return *a.Config, "the config text", nil
	case a.Path != nil:
		b, abs, err := readConfigPath(*a.Path)
		if err != nil {
			return "", "", err
		}
		if err := ScreenInput("path (the file's content)", string(b)); err != nil {
			return "", "", fmt.Errorf("%s: %w", abs, err)
		}
		return string(b), abs, nil
	}
	return "", "", errors.New("give config (the text) or path (a file)")
}

// loadModel parses, validates and resolves a config text, as dmzctl does.
func loadModel(text string) (any, *model.Model, error) {
	v, err := config.Parse([]byte(text))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid YAML: %v", err)
	}
	if v == nil {
		v = config.NewMap()
	}
	if errs := validate.Validate(v); len(errs) > 0 {
		return nil, nil, invalid(errs)
	}
	m, err := model.Resolve(v)
	if err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return nil, nil, invalid(ce.Errors)
		}
		return nil, nil, err
	}
	return v, m, nil
}

// invalidError is a config the validator refuses; Errors is the list dmzctl prints.
type invalidError struct{ Errors []string }

func (e *invalidError) Error() string {
	return "the config is invalid:\n  - " + strings.Join(e.Errors, "\n  - ")
}

func invalid(errs []string) error { return &invalidError{Errors: errs} }

func runValidate(s *Server, _ context.Context, raw json.RawMessage) (string, error) {
	text, origin, err := s.source(raw)
	if err != nil {
		return "", err
	}
	errs := []string{}
	if _, _, err := loadModel(text); err != nil {
		var ie *invalidError
		if errors.As(err, &ie) {
			errs = ie.Errors
		} else {
			errs = []string{err.Error()} // invalid YAML: a list of one
		}
	}
	return jsonText(map[string]any{"origin": origin, "valid": len(errs) == 0, "errors": errs})
}

func runRender(s *Server, _ context.Context, raw json.RawMessage) (string, error) {
	text, origin, err := s.source(raw)
	if err != nil {
		return "", err
	}
	doc, m, err := loadModel(text)
	if err != nil {
		return "", err
	}
	hooverlay.Attach(m, func(p string) string { return paths.RP(s.Root, p) })
	distro.Attach(m, func(p string) string { return paths.RP(s.Root, p) })
	p := render.Render(m)
	refs := secretfiles.Needed(doc)
	files := make([]*renderedFile, 0, len(p.Files))
	for _, f := range p.Files {
		rf := &renderedFile{Path: f.Path, Size: len(f.Content), Mode: fmt.Sprintf("%04o", f.Mode), SecretPaths: []string{}}
		for _, r := range refs {
			if r.Path != "" && strings.Contains(f.Content, r.Path) && !contains(rf.SecretPaths, r.Path) {
				rf.SecretPaths = append(rf.SecretPaths, r.Path)
			}
		}
		files = append(files, rf)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	h := sha256.New()
	for _, f := range p.Files {
		fmt.Fprintf(h, "%s\x00%d\x00%s\x00", f.Path, f.Mode, f.Content)
	}
	return jsonText(map[string]any{
		"origin":          origin,
		"files":           files,
		"rendered_sha256": hex.EncodeToString(h.Sum(nil)),
		"note":            "rendered_sha256 digests the rendered text locally. The plan hash that dmz_apply needs comes only from dmz_plan, which also covers the host state.",
	})
}

type renderedFile struct {
	Path        string   `json:"path"`
	Size        int      `json:"size"`
	Mode        string   `json:"mode"`
	SecretPaths []string `json:"secret_paths"`
}

func runFeatures(s *Server, _ context.Context, raw json.RawMessage) (string, error) {
	text, _, err := s.source(raw)
	if err != nil {
		return "", err
	}
	_, m, err := loadModel(text)
	if err != nil {
		return "", err
	}
	return jsonText(features.Analyse(m)) // R-AI-7
}

func runDiagram(s *Server, _ context.Context, raw json.RawMessage) (string, error) {
	text, _, err := s.source(raw)
	if err != nil {
		return "", err
	}
	_, m, err := loadModel(text)
	if err != nil {
		return "", err
	}
	b, err := diagram.Marshal(diagram.FromModel(m))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func runSecretsCheck(s *Server, _ context.Context, raw json.RawMessage) (string, error) {
	text, origin, err := s.source(raw)
	if err != nil {
		return "", err
	}
	v, err := config.Parse([]byte(text))
	if err != nil {
		return "", fmt.Errorf("invalid YAML: %v", err)
	}
	type row struct {
		Setting string `json:"setting"`
		Path    string `json:"path"`
		Purpose string `json:"purpose"`
		Kind    string `json:"kind"`
		Status  string `json:"status"`
		Mode    string `json:"mode"`
		Size    int64  `json:"size"`
	}
	rows := []row{}
	var commands []string
	ok := true
	for _, r := range secretfiles.Needed(v) {
		st := secretfiles.Inspect(expandHome(r.Path))
		rows = append(rows, row{Setting: r.Key, Path: r.Path, Purpose: r.Purpose, Kind: r.Kind, Status: st.Status, Mode: fmt.Sprintf("%04o", st.Mode), Size: st.Size})
		if st.OK() {
			continue
		}
		ok = false
		switch st.Status {
		case secretfiles.StatusMissing:
			if r.Kind == "hex" || r.Kind == "wg" || r.Kind == "token" {
				cmd := fmt.Sprintf("dmzctl secret generate %s --kind %s", r.Path, r.Kind)
				if strings.HasSuffix(r.Key, "auth_pass_file") {
					cmd += " --bytes 4" // a VRRP password is at most 8 characters: 4 bytes of hex
				}
				commands = append(commands, cmd)
			}
			commands = append(commands, fmt.Sprintf("dmzctl secret set %s", r.Path))
		case secretfiles.StatusBadMode:
			commands = append(commands, fmt.Sprintf("chmod 600 %s", r.Path))
		default:
			commands = append(commands, fmt.Sprintf("dmzctl secret set %s --force", r.Path))
		}
	}
	if commands == nil {
		commands = []string{}
	}
	return jsonText(map[string]any{
		"origin":       origin,
		"ok":           ok,
		"secret_files": rows,
		"commands":     commands,
		"note":         "Run these commands yourself in a terminal (dmzctl secret set prompts with no echo). Never paste a secret value into the chat or the input.",
	})
}

// api calls dmzd with the plan token, or the apply token when apply is set. A socket needs no token: it is root-only (api/auth.go).
func (s *Server) api(ctx context.Context, method, path, ctype string, body []byte, apply bool) ([]byte, error) {
	setting, file := "token_file", s.cfg.TokenFile
	if apply {
		setting, file = "apply_token_file", s.cfg.ApplyTokenFile
	}
	return s.apiToken(ctx, method, path, ctype, body, setting, file)
}

// apiToken is api with the token file named: the plan, the apply or the capture token.
func (s *Server) apiToken(ctx context.Context, method, path, ctype string, body []byte, setting, file string) ([]byte, error) {
	cl := NewClient(s.cfg)
	if cl == nil {
		return nil, errors.New("no dmzd is configured: set url or socket in the dmz-mcp config (docs/admin/MCP.md)")
	}
	tok := ""
	if s.cfg.Host != "" { // over SSH the key's scope is the authority: no token exists to read
		return cl.Do(ctx, method, path, ctype, "", body)
	}
	if file != "" || s.cfg.Socket == "" {
		t, err := s.readToken(file, setting)
		if err != nil {
			return nil, err
		}
		tok = t
	}
	return cl.Do(ctx, method, path, ctype, tok, body)
}

// runCapture forwards the typed fields to POST /v1/capture with the capture token (R-AI-13). Unknown fields are refused here too: nothing but the typed
// spec goes to the firewall, never a filter expression. The answer carries the packets and the findings with their hints.
func runCapture(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Interface  string   `json:"interface"`
		Hosts      []string `json:"hosts,omitempty"`
		Ports      []int    `json:"ports,omitempty"`
		Protocol   string   `json:"protocol,omitempty"`
		Direction  string   `json:"direction,omitempty"`
		MaxPackets int      `json:"max_packets,omitempty"`
		MaxSeconds int      `json:"max_seconds,omitempty"`
		SnapLen    int      `json:"snap_len,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || a.Interface == "" {
		return "", errors.New("the arguments must be the typed fields (interface, hosts, ports, protocol, direction, max_packets, max_seconds, snap_len); interface is required")
	}
	body, _ := json.Marshal(a)
	b, err := s.apiToken(ctx, http.MethodPost, "/v1/capture", jsonType, body, "capture_token_file", s.cfg.CaptureTokenFile)
	if err != nil {
		return "", err
	}
	var r struct {
		PacketCount int `json:"packet_count"`
		Findings    []struct {
			ID, Severity, Hint string
		} `json:"findings"`
	}
	_ = json.Unmarshal(b, &r)
	head := fmt.Sprintf("%d packets read, %d finding(s). Read each finding's hint; to follow one flow, capture the other side as well (LAN, then WAN with direction out).\n", r.PacketCount, len(r.Findings))
	return head + pretty(b), nil
}

func runStatus(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	b, err := s.api(ctx, http.MethodGet, "/v1/status", "", nil, false)
	if err != nil {
		return "", err
	}
	return pretty(b), nil
}

func runTest(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Checks []string `json:"checks"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return "", fmt.Errorf("arguments: %w", err)
		}
	}
	q := url.Values{}
	for _, c := range a.Checks {
		q.Add("check", c)
	}
	path := "/v1/test"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	b, err := s.api(ctx, http.MethodGet, path, "", nil, false)
	if err != nil {
		return "", err
	}
	return pretty(b), nil
}

func runGetConfig(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	b, err := s.api(ctx, http.MethodGet, "/v1/config", "", nil, false)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func runPlan(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Config *string `json:"config"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", errors.New("the arguments must be a JSON object")
	}
	doc := ""
	if a.Config != nil {
		doc = *a.Config
	}
	b, err := s.api(ctx, http.MethodPost, "/v1/plan", yamlType, []byte(doc), false)
	if err != nil {
		return "", err
	}
	var cp struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(b, &cp); err != nil || cp.Hash == "" {
		return "", errors.New("dmzd sent a plan without a hash")
	}
	s.mu.Lock()
	s.planHash, s.planDoc = cp.Hash, doc
	s.mu.Unlock()
	return "plan_hash: " + cp.Hash + "\n" + pretty(b), nil
}

func runApply(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		PlanHash string `json:"plan_hash"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.PlanHash == "" {
		return "", errors.New("plan_hash is required: the hash of the last dmz_plan")
	}
	s.mu.Lock()
	want, doc := s.planHash, s.planDoc
	s.mu.Unlock()
	if want == "" {
		return "", errors.New("there is no plan in this session: run dmz_plan first")
	}
	if a.PlanHash != want {
		return "", errors.New("plan_hash is not the hash of the last dmz_plan in this session: plan again")
	}
	body, _ := json.Marshal(map[string]any{"document": doc, "hash": want})
	b, err := s.api(ctx, http.MethodPost, "/v1/apply", jsonType, body, true)
	s.mu.Lock()
	s.planHash, s.planDoc = "", ""
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	var r struct {
		Pending struct {
			ID       string    `json:"id"`
			Deadline time.Time `json:"deadline"`
		} `json:"pending"`
	}
	_ = json.Unmarshal(b, &r)
	s.mu.Lock()
	s.pendingID = r.Pending.ID
	s.mu.Unlock()
	return fmt.Sprintf("applied; the rollback timer runs until %s. Run dmz_confirm to keep it or dmz_rollback to undo it.\n", r.Pending.Deadline.Format(time.RFC3339)) + pretty(b), nil
}

func runConfirm(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", errors.New("the arguments must be a JSON object")
	}
	s.mu.Lock()
	id := a.ID
	if id == "" {
		id = s.pendingID
	}
	s.mu.Unlock()
	if id == "" {
		return "", errors.New("no pending apply in this session: give id")
	}
	body, _ := json.Marshal(map[string]string{"id": id})
	b, err := s.api(ctx, http.MethodPost, "/v1/confirm", jsonType, body, true)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.pendingID = ""
	s.mu.Unlock()
	return pretty(b), nil
}

func runRollback(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	b, err := s.api(ctx, http.MethodPost, "/v1/rollback", "", nil, true)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.pendingID = ""
	s.mu.Unlock()
	return pretty(b), nil
}

// jsonText is an indented JSON text of v (the result of a local tool).
func jsonText(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// pretty indents a JSON answer, or returns it as it is.
func pretty(b []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		return buf.String()
	}
	return string(b)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
