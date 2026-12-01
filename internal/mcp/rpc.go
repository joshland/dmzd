// SPDX-License-Identifier: GPL-2.0-only

// Package mcp is the dmz-mcp server: a Model Context Protocol server over stdio (JSON-RPC 2.0, one message per line) that gives a
// model the dmzd tools of docs/dev/design/ai-skill-mcp.md (R-AI-1..3). The model never sees a token, a key or a secret file: every
// input is screened (ScreenInput), every output and log line is redacted (Redact), and `path` arguments are read through a guard.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// ProtocolVersion is the MCP revision the server answers with (R-AI-1).
const ProtocolVersion = "2025-06-18"

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// protoError is a JSON-RPC error (a protocol failure, not a tool failure, which is a result with isError).
type protoError struct {
	code int
	msg  string
}

func (e *protoError) Error() string { return e.msg }

// Server is the MCP server. Tokens read from the config files are remembered for the redaction filter (never written anywhere).
type Server struct {
	cfg *Config
	log io.Writer

	// Root is DMZ_ROOT, read by the entry point (A-7); "" for none.
	Root string

	mu        sync.Mutex
	seen      map[string]bool // every token value read in this process: the extras of Redact
	planHash  string          // the hash of the last dmz_plan in this process (R-AI-1: apply needs it)
	planDoc   string          // the document that plan was made for, sent again on apply
	pendingID string          // the apply waiting for its confirm
}

// New returns a server for the config (a zero Config is fine: only the local tools work).
func New(cfg *Config, log io.Writer) *Server {
	if cfg == nil {
		cfg = &Config{}
	}
	if log == nil {
		log = io.Discard
	}
	return &Server{cfg: cfg, log: log, seen: map[string]bool{}}
}

// Serve reads newline-delimited JSON-RPC messages from r and writes the replies to w until r ends.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	bw := bufio.NewWriter(w)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if out, ok := s.handle(context.Background(), []byte(line)); ok {
			if _, err := bw.Write(append(out, '\n')); err != nil {
				return err
			}
			if err := bw.Flush(); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// handle answers one message. ok is false for a notification (no reply).
func (s *Server) handle(ctx context.Context, line []byte) (out []byte, ok bool) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		var arr []json.RawMessage
		if json.Unmarshal(line, &arr) == nil {
			return s.errorReply(nil, codeInvalidRequest, "batch requests are not supported"), true
		}
		return s.errorReply(nil, codeParse, "parse error: the message is not JSON"), true
	}
	notification := len(req.ID) == 0
	if req.JSONRPC != "2.0" || req.Method == "" {
		if notification {
			return nil, false
		}
		return s.errorReply(req.ID, codeInvalidRequest, "invalid request"), true
	}
	if notification {
		return nil, false // notifications/initialized and the rest: no reply
	}
	result, err := s.dispatch(ctx, req)
	if err != nil {
		pe, isProto := err.(*protoError)
		if !isProto {
			pe = &protoError{code: -32603, msg: s.redact(err.Error())}
		}
		return s.errorReply(req.ID, pe.code, pe.msg), true
	}
	b, err := json.Marshal(response{JSONRPC: "2.0", ID: req.ID, Result: result})
	if err != nil {
		return s.errorReply(req.ID, -32603, "internal error"), true
	}
	return b, true
}

func (s *Server) errorReply(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
	return b
}

func (s *Server) dispatch(ctx context.Context, req request) (any, error) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "dmz-mcp", "version": version.Version},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		var list []map[string]any
		for _, t := range s.available() {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.Schema})
		}
		if list == nil {
			list = []map[string]any{}
		}
		return map[string]any{"tools": list}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	}
	return nil, &protoError{code: codeMethodNotFound, msg: "method not found: " + req.Method}
}

// callTool runs a tool. Failures of the tool (bad input, a refused path, dmzd down) are results with isError true; an unknown or
// unavailable tool is a protocol error (-32601), so that a disabled apply tool looks the same as one that does not exist.
func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &protoError{code: codeInvalidParams, msg: "tools/call needs a tool name"}
	}
	var t *tool
	for _, x := range s.available() {
		if x.Name == p.Name {
			t = x
			break
		}
	}
	if t == nil {
		return nil, &protoError{code: codeMethodNotFound, msg: "unknown tool: " + p.Name}
	}
	text, err := s.runTool(ctx, t, p.Arguments)
	if err != nil {
		s.logf("tool %s failed: %v", t.Name, err)
		return toolResult(s.redact(err.Error()), true), nil
	}
	return toolResult(s.redact(text), false), nil
}

func (s *Server) runTool(ctx context.Context, t *tool, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", fmt.Errorf("the arguments must be a JSON object")
	}
	for k, v := range fields {
		var str string
		if json.Unmarshal(v, &str) == nil {
			if err := ScreenInput(k, str); err != nil {
				return "", err
			}
			if s.holdsKnownToken(str) {
				return "", fmt.Errorf("%s holds a dmzd token: tokens never go through the model", k)
			}
		}
	}
	return t.run(s, ctx, raw)
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

// available is the tool list of this configuration: the apply tools only with allow_apply and an apply token file (R-AI-1), dmz_capture only with allow_capture and a capture token file (R-AI-13).
func (s *Server) available() []*tool {
	var out []*tool
	for _, t := range allTools {
		if t.Apply && !s.cfg.ApplyEnabled() || t.Capture && !s.cfg.CaptureEnabled() {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (s *Server) logf(format string, args ...any) {
	fmt.Fprintln(s.log, s.redact(fmt.Sprintf(format, args...)))
}

// redact is Redact with every token this process has read as extras.
func (s *Server) redact(text string) string {
	return Redact(text, s.extras()...)
}

func (s *Server) extras() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.seen))
	for k := range s.seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) holdsKnownToken(text string) bool {
	for _, e := range s.extras() {
		if e != "" && strings.Contains(text, e) {
			return true
		}
	}
	return false
}
