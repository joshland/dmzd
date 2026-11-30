// SPDX-License-Identifier: GPL-2.0-only

package mcp

// The AI tools `dmz-mcp setup` registers dmz-mcp in (R-AI-11). A target is written only where its configuration format is confirmed from
// the vendor's documentation (the URL is in the comment beside it); a target that cannot be confirmed is listed as not supported, with the reason.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
)

// harness is one AI tool. register writes (or, in a dry run, describes) the server entry `dmz` and returns what it did.
type harness struct {
	name        string
	unsupported string // the reason this tool cannot be registered; empty when it can
	detect      func(e *setupEnv) bool
	register    func(e *setupEnv) (string, error)
	next        string // the step after registration
}

// harnesses is the table. Order is the order --list and the setup print.
var harnesses = []*harness{
	{
		// https://code.claude.com/docs/en/mcp: `claude mcp add -s user NAME -- COMMAND`; user scope lives in ~/.claude.json.
		name:     "claude-code",
		detect:   func(e *setupEnv) bool { return hasCommand(e, "claude") },
		register: registerClaudeCode,
		next:     "start a new Claude Code session and check the server with /mcp",
	},
	{
		// https://modelcontextprotocol.io/docs/develop/connect-local-servers: the file per platform, the mcpServers key.
		name:     "claude-desktop",
		detect:   func(e *setupEnv) bool { return dirExists(claudeDesktopDir(e.home)) },
		register: registerClaudeDesktop,
		next:     "quit Claude Desktop completely (the tray icon too) and start it again; if the server does not show, read its log mcp-server-dmz.log in the Claude logs folder",
	},
	{
		// https://learn.chatgpt.com/docs/extend/mcp?surface=cli (the Codex CLI page): ~/.codex/config.toml, [mcp_servers.NAME], and `codex mcp add`.
		name:     "codex",
		detect:   func(e *setupEnv) bool { return hasCommand(e, "codex") || dirExists(filepath.Join(e.home, ".codex")) },
		register: registerCodex,
		next:     "run codex mcp list to see dmz; new Codex sessions pick it up",
	},
	{
		// https://geminicli.com/docs/tools/mcp-server/: ~/.gemini/settings.json, the mcpServers key. The page notes the CLI was replaced by
		// the Antigravity CLI for some plans on 2026-06-18; the entry is the same where Gemini CLI still runs.
		name:     "gemini",
		detect:   func(e *setupEnv) bool { return hasCommand(e, "gemini") || dirExists(filepath.Join(e.home, ".gemini")) },
		register: registerGemini,
		next:     "restart Gemini CLI",
	},
	{
		// https://opencode.ai/docs/mcp-servers/ and https://opencode.ai/docs/config/: ~/.config/opencode/opencode.json, the mcp.servers key,
		// {"type": "local", "command": [...]}.
		name: "opencode",
		detect: func(e *setupEnv) bool {
			return hasCommand(e, "opencode") || dirExists(filepath.Join(e.home, ".config", "opencode"))
		},
		register: registerOpenCode,
		next:     "restart opencode",
	},
	{
		name:        "chatgpt",
		unsupported: "ChatGPT's MCP support (developer mode) connects to remote servers over SSE or streaming HTTP only; a local stdio server such as dmz-mcp cannot be added (https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-connectors). a tunnel to a local server would be needed, and setup does not set one up",
	},
	{
		name:        "vscode",
		unsupported: "the user-profile mcp.json format is documented (a servers key, type stdio, https://code.visualstudio.com/docs/copilot/reference/mcp-configuration) but the docs do not state its path on Linux; add it with MCP: Open User Configuration in VS Code",
	},
	{
		name:        "cursor",
		unsupported: "its MCP documentation could not be fetched from the vendor site (the address redirects elsewhere), so the file format is not confirmed",
	},
	{
		name:        "pi",
		unsupported: "no official MCP format could be confirmed: the sources disagree on whether the Pi coding agent has MCP support, and the community extensions use their own files",
	},
}

// harnessByName returns the harness of a name, or nil.
func harnessByName(name string) *harness {
	for _, h := range harnesses {
		if h.name == name {
			return h
		}
	}
	return nil
}

// serverEntryJSON is the entry of a JSON harness that starts dmz-mcp by its absolute path, with no arguments and no secret (R-AI-11).
func serverEntryJSON(e *setupEnv) map[string]any {
	return map[string]any{"command": e.exe, "args": []string{}}
}

func registerClaudeDesktop(e *setupEnv) (string, error) {
	return e.jsonEntry(filepath.Join(claudeDesktopDir(e.home), "claude_desktop_config.json"), []string{"mcpServers"}, serverEntryJSON(e))
}

func registerGemini(e *setupEnv) (string, error) {
	return e.jsonEntry(filepath.Join(e.home, ".gemini", "settings.json"), []string{"mcpServers"}, serverEntryJSON(e))
}

func registerOpenCode(e *setupEnv) (string, error) {
	return e.jsonEntry(filepath.Join(e.home, ".config", "opencode", "opencode.json"), []string{"mcp", "servers"},
		map[string]any{"type": "local", "command": []string{e.exe}})
}

// claudeDesktopDir is the directory of claude_desktop_config.json on this platform (Linux, macOS, Windows), as the MCP docs give it.
func claudeDesktopDir(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Claude")
	case "windows":
		if appdata := os.Getenv("APPDATA"); appdata != "" {
			return filepath.Join(appdata, "Claude")
		}
		return filepath.Join(home, "AppData", "Roaming", "Claude")
	default:
		return filepath.Join(home, ".config", "Claude")
	}
}

// registerClaudeCode calls `claude mcp add`, the harness's own command (R-AI-11). An existing `dmz` server with the same command is left
// alone; another one is replaced only with --force.
func registerClaudeCode(e *setupEnv) (string, error) {
	var out, errb bytes.Buffer
	present := e.run.Run("claude", []string{"mcp", "get", "dmz"}, &out, &errb) == nil
	if present && strings.Contains(out.String(), e.exe) {
		return "unchanged", nil
	}
	if present && !e.force {
		return "", errors.New("claude already has a dmz server with another command (rerun with --force to replace it)")
	}
	store := filepath.Join(e.home, ".claude.json")
	if e.dry {
		if present {
			e.say("would run: claude mcp remove dmz -s user")
		}
		e.say("would run: claude mcp add -s user dmz -- %s", e.exe)
		return "would add", nil
	}
	if exists(store) {
		if err := backupFile(store, e.now); err != nil {
			return "", err
		}
	}
	if present {
		if err := e.run.Run("claude", []string{"mcp", "remove", "dmz", "-s", "user"}, e.errw, e.errw); err != nil {
			return "", fmt.Errorf("claude mcp remove: %w", err)
		}
	}
	if err := e.run.Run("claude", []string{"mcp", "add", "-s", "user", "dmz", "--", e.exe}, e.errw, e.errw); err != nil {
		return "", fmt.Errorf("claude mcp add: %w", err)
	}
	if present {
		return "updated", nil
	}
	return "added", nil
}

// registerCodex calls `codex mcp add` (R-AI-11), which writes [mcp_servers.dmz] to ~/.codex/config.toml. The file is backed up first. An
// existing section is checked by its command line and left alone when it matches; another one is never edited by setup.
func registerCodex(e *setupEnv) (string, error) {
	path := filepath.Join(e.home, ".codex", "config.toml")
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if body, found := tomlSection(string(b), "mcp_servers.dmz"); found {
		if tomlValue(body, "command") == e.exe {
			return "unchanged", nil
		}
		return "", fmt.Errorf("%s already has [mcp_servers.dmz] with another command: edit or remove that section by hand", path)
	}
	if e.dry {
		e.say("would run: codex mcp add dmz -- %s", e.exe)
		return "would add", nil
	}
	if exists(path) {
		if err := backupFile(path, e.now); err != nil {
			return "", err
		}
	}
	if err := e.run.Run("codex", []string{"mcp", "add", "dmz", "--", e.exe}, e.errw, e.errw); err != nil {
		return "", fmt.Errorf("codex mcp add: %w", err)
	}
	return "added", nil
}

// tomlSection returns the lines under the header [name] up to the next header, and whether the header exists. It is a line scan for
// this one section, not a TOML parser: a section it cannot read is reported as differing, never guessed at.
func tomlSection(text, name string) (string, bool) {
	var body []string
	in := false
	found := false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			in = t == "["+name+"]"
			found = found || in
			continue
		}
		if in {
			body = append(body, t)
		}
	}
	return strings.Join(body, "\n"), found
}

// tomlValue reads a basic-string key (key = "value") from a section body; "" when absent.
func tomlValue(body, key string) string {
	for _, l := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			return v[1 : len(v)-1]
		}
		return ""
	}
	return ""
}

// jsonEntry sets the entry `dmz` under the object at keys in a JSON file (creating the file and the objects, keeping every other key).
// An existing `dmz` entry with the same content is left alone; a different one is replaced only with --force. The file is backed up
// before it changes; a file that is not plain JSON is refused, never rewritten (a comment would be lost).
func (e *setupEnv) jsonEntry(path string, keys []string, entry map[string]any) (string, error) {
	doc := map[string]any{}
	mode := fs.FileMode(0o600)
	existed := exists(path)
	if existed {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
		if len(bytes.TrimSpace(b)) > 0 {
			if err := json.Unmarshal(b, &doc); err != nil {
				return "", fmt.Errorf("%s is not plain JSON (%v): add the dmz entry by hand, see docs/admin/MCP.md", path, err)
			}
		}
	}
	cur := doc
	for _, k := range keys {
		v, ok := cur[k]
		if !ok {
			next := map[string]any{}
			cur[k] = next
			cur = next
			continue
		}
		next, ok := v.(map[string]any)
		if !ok {
			return "", fmt.Errorf("%s: %s is not an object", path, k)
		}
		cur = next
	}
	// The entry as the file would hold it, for the comparison.
	raw, _ := json.Marshal(entry)
	var want any
	_ = json.Unmarshal(raw, &want)
	if have, ok := cur["dmz"]; ok {
		if reflect.DeepEqual(have, want) {
			return "unchanged", nil
		}
		if !e.force {
			return "", fmt.Errorf("%s already has a dmz entry that differs (rerun with --force to replace it)", path)
		}
	}
	_, had := cur["dmz"]
	status := "added"
	if had {
		status = "updated"
	}
	if e.dry {
		e.say("would write %s: %s the dmz entry", path, status)
		return "would " + map[string]string{"added": "add", "updated": "update"}[status], nil
	}
	cur["dmz"] = want
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if existed {
		if err := backupFile(path, e.now); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(path, out, mode); err != nil {
		return "", err
	}
	return status, nil
}

// hasCommand reports whether a command is on PATH.
func hasCommand(e *setupEnv, name string) bool {
	if e.lookPath == nil {
		return false
	}
	_, err := e.lookPath(name)
	return err == nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
