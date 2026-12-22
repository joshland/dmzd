// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// shBuiltins are the commands dash and bash run without starting a program.
var shBuiltins = map[string]bool{
	"[": true, "test": true, "echo": true, "printf": true, "read": true, "exit": true, "return": true, "set": true, "shift": true, "local": true,
	"export": true, "wait": true, "trap": true, "cd": true, ":": true, ".": true, "eval": true, "break": true, "continue": true, "true": true,
	"false": true, "kill": true, "exec": true, "command": true, "unset": true, "umask": true, "type": true,
}

var shKeywords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "while": true, "until": true, "do": true,
	"done": true, "esac": true, "!": true, "{": true, "}": true, "in": true}

var shAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// shCommands returns the command word of every simple command of a POSIX shell script, the ones inside $( ) included; a word that is an
// expansion is returned as it is ("$CT"). Enough of the grammar for the scripts dmzd renders: quotes, ${ }, $( ), $(( )), comments, case
// patterns, function definitions, && || ; & | and subshells.
func shCommands(src string) []string {
	var out []string
	var scan func(i int, closer byte) int
	scan = func(i int, closer byte) int {
		var words []string
		var w strings.Builder
		inWord := false
		depth := 0
		var cases []bool // one per open case: whether it reads a pattern now
		pattern := func() bool { return len(cases) > 0 && cases[len(cases)-1] }
		heredoc := "" // the delimiter of a here-document that starts at the next newline
		endWord := func() {
			if !inWord {
				return
			}
			x := w.String()
			w.Reset()
			inWord = false
			switch {
			case pattern() && x == "esac":
				cases = cases[:len(cases)-1]
				words = words[:0]
				return
			case pattern():
				return // a word of a case pattern
			case x == "in" && len(words) > 0 && words[0] == "case":
				cases = append(cases, true)
				words = words[:0]
				return
			case x == "esac" && len(words) == 0 && len(cases) > 0:
				cases = cases[:len(cases)-1]
				return
			}
			words = append(words, x)
		}
		endCmd := func(pattern bool) {
			endWord()
			if !pattern {
				for j, x := range words {
					if shAssign.MatchString(x) || shKeywords[x] {
						continue
					}
					if x == "for" || x == "case" {
						break
					}
					if (x == "exec" || x == "command") && j+1 < len(words) {
						continue
					}
					out = append(out, x)
					break
				}
			}
			words = words[:0]
		}
		for i < len(src) {
			c := src[i]
			switch {
			case closer != 0 && c == closer && depth == 0:
				endCmd(false)
				return i + 1
			case c == '\'':
				j := strings.IndexByte(src[i+1:], '\'')
				w.WriteString("'q'")
				inWord = true
				i += j + 2
				continue
			case c == '"':
				i = scanDouble(src, i+1, func(k int) int { return scan(k, ')') })
				w.WriteString("\"q\"")
				inWord = true
				continue
			case c == '\\':
				w.WriteByte(src[i+1])
				inWord = true
				i += 2
				continue
			case strings.HasPrefix(src[i:], "$(("):
				i = skipArith(src, i+3)
				w.WriteString("$n")
				inWord = true
				continue
			case strings.HasPrefix(src[i:], "$("):
				i = scan(i+2, ')')
				w.WriteString("$c")
				inWord = true
				continue
			case strings.HasPrefix(src[i:], "${"):
				j := strings.IndexByte(src[i:], '}')
				w.WriteString(src[i : i+j+1])
				inWord = true
				i += j + 1
				continue
			case c == '#' && !inWord:
				j := strings.IndexByte(src[i:], '\n')
				if j < 0 {
					return len(src)
				}
				i += j
				continue
			case c == '(':
				if inWord && i+1 < len(src) && src[i+1] == ')' { // name() { ... }: a function definition
					w.Reset()
					inWord = false
					words = words[:0]
					i += 2
					continue
				}
				endCmd(false)
				depth++
			case c == ')' && pattern():
				w.Reset()
				inWord = false
				cases[len(cases)-1] = false
			case c == '|' && pattern():
				endWord()
			case c == ';' && strings.HasPrefix(src[i:], ";;") && len(cases) > 0:
				endCmd(false)
				cases[len(cases)-1] = true
				i += 2
				continue
			case c == '<' && strings.HasPrefix(src[i:], "<<"):
				endWord()
				i += 2
				for i < len(src) && (src[i] == '-' || src[i] == ' ') {
					i++
				}
				j := i
				for j < len(src) && !strings.ContainsRune(" \t\n;|&)", rune(src[j])) {
					j++
				}
				heredoc = strings.Trim(src[i:j], `'"`)
				i = j
				continue
			case c == '\n' && heredoc != "":
				endCmd(false)
				for i < len(src) { // skip the document's lines up to its delimiter
					j := strings.IndexByte(src[i+1:], '\n')
					if j < 0 {
						return len(src)
					}
					line := src[i+1 : i+1+j]
					i += j + 1
					if strings.TrimLeft(line, "\t") == heredoc {
						break
					}
				}
				heredoc = ""
				continue
			case c == ')':
				if depth > 0 {
					endCmd(false)
					depth--
				} else {
					endCmd(true) // a case pattern
				}
			case c == '\n' || c == ';' || c == '&' || c == '|' || c == '{' || c == '}':
				if (c == '{' || c == '}') && inWord {
					w.WriteByte(c)
					break
				}
				endCmd(false)
			case c == ' ' || c == '\t':
				endWord()
			case c == '>' || c == '<':
				endWord()
				i++
				for i < len(src) && (src[i] == '>' || src[i] == '&' || src[i] == ' ') {
					i++
				}
				for i < len(src) && !strings.ContainsRune(" \t\n;|&)", rune(src[i])) {
					i++
				}
				continue
			default:
				if c >= '0' && c <= '9' && !inWord && i+1 < len(src) && src[i+1] == '>' { // 2>/dev/null
					i++
					continue
				}
				w.WriteByte(c)
				inWord = true
			}
			i++
		}
		endCmd(false)
		return i
	}
	scan(0, 0)
	return out
}

// scanDouble skips a double-quoted string from i (after the quote), handing each $( ) inside to sub; it returns the index after the closing quote.
func scanDouble(src string, i int, sub func(int) int) int {
	for i < len(src) {
		switch {
		case src[i] == '\\':
			i += 2
		case src[i] == '"':
			return i + 1
		case strings.HasPrefix(src[i:], "$(("):
			i = skipArith(src, i+3)
		case strings.HasPrefix(src[i:], "$("):
			i = sub(i + 2)
		case strings.HasPrefix(src[i:], "${"):
			i += strings.IndexByte(src[i:], '}') + 1
		default:
			i++
		}
	}
	return i
}

func skipArith(src string, i int) int {
	d := 2
	for ; i < len(src) && d > 0; i++ {
		switch src[i] {
		case '(':
			d++
		case ')':
			d--
		}
	}
	return i
}

var shFuncDef = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\(\)`)
var shVarDef = regexp.MustCompile(`(?m)^([A-Za-z_][A-Za-z0-9_]*)="?([^" \n]*)`)

// TestShCommands_RHA58 checks the tokenizer itself on the constructs the scripts use.
func TestShCommands_RHA58(t *testing.T) {
	src := `#!/bin/sh
log() { printf 'x %s\n' "$*" >> /run/f 2>/dev/null; } # a comment with words
CT="/usr/bin/conntrackd -C /etc/c.conf"
out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER" 2>&1) || log "failed: $(printf %s "$out" | head -c 300)"
case "$STATE" in
MASTER) systemctl --no-block start x || log "cannot" ;;
BACKUP|FAULT) $CT -t || true ;;
*) i=$((i + 1)) ;;
esac
[ -x /a/b.sh ] && /a/b.sh "$STATE"
( /usr/bin/x update >/dev/null 2>&1 & )
for d in "$@"; do sysctl -qw a=1; done
exec /usr/bin/ping -c 1 x
v=$(awk -v l="$(cat $LAST)" 'BEGIN { printf "%.2f", 1 }')
echo "${TL# *=}" | tr ' ' '\n' > $P.$$ && mv -f $P.$$ $P
case $gw in *[!0-9.]*) gw= ;; esac
ip -force -batch - 2>/dev/null <<EOF
rule add from 1.2.3.4 lookup 2000
EOF
sed -n p f
`
	got := shCommands(src)
	want := []string{"printf", "/usr/bin/dmzctl", "printf", "head", "log", "systemctl", "log", "$CT", "true", "[", "/a/b.sh", "/usr/bin/x", "sysctl", "/usr/bin/ping", "cat", "awk", "echo", "tr", "mv", "ip", "sed"}
	if !slices.Equal(got, want) {
		t.Errorf("commands\n got %q\nwant %q", got, want)
	}
}

// R-HA-58 (Q-HA-55 C). TestHAPin_RHA58_ListsEveryProgramTheScriptsStart: on every guarded pair (the examples and the shaped and IPsec pairs of the
// render testdata) the pin list is rendered, names notify.sh and every other transition script the plan has, and every command those scripts
// start is in it: by its path, by its name, or a shell builtin or one of the script's functions. A variable used as a command ($CT, $DHCPCD) is
// checked by its value. Split-ha has no guard and no list.
func TestHAPin_RHA58_ListsEveryProgramTheScriptsStart(t *testing.T) {
	scripts := []string{kaNotify, kaIPv6, kaBirdGate, kaWanSh, sharedwanCheck, sharedwanHook, paths.ShapingScript, GuardAliveScript, timeRoleScript}
	var plans []struct {
		name string
		p    *plan.Plan
	}
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		plans = append(plans, struct {
			name string
			p    *plan.Plan
		}{ex, renderExample(t, ex)})
	}
	for _, c := range []string{"shaping-vip-ha", "shaping-shared-ha"} {
		_, p := renderShapingCase(t, c)
		plans = append(plans, struct {
			name string
			p    *plan.Plan
		}{c, p})
	}
	n := 0
	for _, c := range plans {
		_, guarded := fileText(c.p, sharedwanGuardUnit)
		if strings.HasPrefix(c.name, "gateway-split-ha") { // the split guard is not pinned yet (R-SPLIT-11 gap)
			guarded = false
		}
		list, ok := fileText(c.p, paths.HAPinList)
		if ok != guarded {
			t.Errorf("%s: guard unit %v, pin list %v", c.name, guarded, ok)
			continue
		}
		if !ok {
			continue
		}
		if !strings.Contains(list, "\n?/usr/share/zoneinfo/UTC0\n") { // glibc tries TZ=UTC0 as a file first (R-HA-58)
			t.Errorf("%s: the list lacks the failover TZ's zone file", c.name)
		}
		n++
		entries := map[string]bool{}
		for _, l := range strings.Split(list, "\n") {
			if l != "" && !strings.HasPrefix(l, "#") {
				entries[l] = true
			}
		}
		used := map[string]bool{"conntrack": true, "ip": true} // dmzctl's heal starts these by name (R-NAT-9)
		for _, s := range scripts {
			text, has := fileText(c.p, s)
			if !has {
				continue
			}
			if !entries[s] {
				t.Errorf("%s: %s is rendered but not in the pin list", c.name, s)
			}
			funcs := map[string]bool{}
			for _, m := range shFuncDef.FindAllStringSubmatch(text, -1) {
				funcs[m[1]] = true
			}
			vars := map[string]string{}
			for _, m := range shVarDef.FindAllStringSubmatch(text, -1) {
				vars[m[1]] = m[2]
			}
			for _, cmd := range shCommands(text) {
				if strings.HasPrefix(cmd, "$") {
					v, ok := vars[strings.Trim(cmd, "${}")]
					if !ok {
						t.Errorf("%s: %s runs %s, a variable the test cannot resolve", c.name, s, cmd)
						continue
					}
					cmd = v
				}
				used[cmd] = true
				if shBuiltins[cmd] || funcs[cmd] || entries[cmd] {
					continue
				}
				if cmd == "logger" && s == paths.ShapingScript { // its log() without HA only; a pair's shaper writes the HA log file (report-129)
					continue
				}
				t.Errorf("%s: %s starts %q, which is not in the pin list", c.name, s, cmd)
			}
		}
		for e := range entries {
			if strings.HasPrefix(e, "/usr/lib/dmz/") && !slices.Contains(scripts, e) {
				t.Errorf("%s: the list names %s, which the test does not read", c.name, e)
			}
			if !strings.HasPrefix(e, "/") && !strings.HasPrefix(e, "?") && !used[e] {
				t.Errorf("%s: the list names %s, which no script starts", c.name, e)
			}
		}
	}
	if n < 8 {
		t.Fatalf("only %d guarded pairs rendered a pin list", n)
	}
}

// R-HA-58, R-HA-7. TestHA_RHA58_KeepalivedLocksItsMemoryAndTheScriptsHaveAFixedPath: on every HA example keepalived locks its own memory
// (vrrp_no_swap, checker_no_swap in global_defs) and its drop-in gives it, and so the scripts it runs, the PATH the guard pins the programs from
// and the C locale (no locale file read at a shell's start).
func TestHA_RHA58_KeepalivedLocksItsMemoryAndTheScriptsHaveAFixedPath(t *testing.T) {
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	n := 0
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		p := renderExample(t, ex)
		conf, ok := fileText(p, kaConf)
		if !ok {
			continue
		}
		n++
		g := conf[strings.Index(conf, "global_defs {"):]
		g = g[:strings.Index(g, "}")]
		for _, w := range []string{"\n    vrrp_no_swap ", "\n    checker_no_swap\n"} {
			if !strings.Contains(g, w) {
				t.Errorf("%s: global_defs lacks %q:\n%s", ex, strings.TrimSpace(w), g)
			}
		}
		if d, _ := fileText(p, kaDropin); !strings.Contains(d, "\nEnvironment=PATH="+paths.HAScriptPATH+" LC_ALL=C TZ=UTC0 DMZ_JOURNAL_SPOOL=1\n") {
			t.Errorf("%s: the drop-in has no fixed PATH and locale:\n%s", ex, d)
		}
	}
	if n < 8 { // the two split-ha examples run no keepalived (R-SPLIT-11)
		t.Fatalf("only %d HA examples", n)
	}
}

// R-HA-58 (owner, 2026-12-11: "we should default to UTC0 but allow it to be overrideen in dmzd.yml"). TestHA_RHA58_FailoverTZ: keepalived and
// its scripts run with TZ=UTC0 unless time.tz says otherwise, and the pin list names the zone file glibc looks for under that TZ.
func TestHA_RHA58_FailoverTZ(t *testing.T) {
	for _, c := range []struct{ tz, env, pin string }{
		{"", "TZ=UTC0", "?/usr/share/zoneinfo/UTC0"},
		{"Europe/Berlin", "TZ=Europe/Berlin", "?/usr/share/zoneinfo/Europe/Berlin"},
		{":/etc/dmz/zone", "TZ=:/etc/dmz/zone", "?/etc/dmz/zone"},
	} {
		doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", "gateway-ha-vpn.yml"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		if c.tz != "" {
			m.Time = &model.TimeConf{Servers: model.DefaultTimeServers(), TZ: c.tz}
		}
		p := Render(m)
		d, _ := fileText(p, kaDropin)
		if !strings.Contains(d, " LC_ALL=C "+c.env+" DMZ_JOURNAL_SPOOL=1\n") {
			t.Errorf("%q: drop-in\n%s", c.tz, d)
		}
		l, _ := fileText(p, paths.HAPinList)
		if !strings.Contains(l, "\n"+c.pin+"\n") {
			t.Errorf("%q: pin list lacks %s:\n%s", c.tz, c.pin, l)
		}
		if !strings.HasPrefix(c.pin, "?/usr/share/zoneinfo/") {
			continue
		}
		name := strings.TrimPrefix(c.pin, "?/usr/share/zoneinfo/")
		for _, d := range []string{"/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo/"} { // Go's zone directories (V27: dmzctl)
			if !strings.Contains(l, "\n?"+d+name+"\n") {
				t.Errorf("%q: pin list lacks Go's %s%s", c.tz, d, name)
			}
		}
	}
}

// R-TIME-17 (owner, 2026-12-11: "set TZ in a fashion that causes all services and logins to get the variable, and we'll leave /etc/localtime
// alone"; every node; "/etc/environment and /etc/systemd/system.conf.d/10-tz.conf"; "Feel free to add a third file to profile.d").
// TestTime_RTIME17_TZForEveryServiceAndLogin: every example, schema 1 and 2, HA or not, gives systemd's manager (DefaultEnvironment), pam_env's
// logins (/etc/environment) and login shells (profile.d) TZ=UTC0, time.tz
// overrides it, and nothing renders /etc/localtime.
func TestTime_RTIME17_TZForEveryServiceAndLogin(t *testing.T) {
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	if len(exs) < 20 {
		t.Fatalf("%d examples", len(exs))
	}
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		p := renderExample(t, ex)
		for file, want := range map[string]string{tzSystemConf: "# /etc/systemd/system.conf.d/10-tz.conf\n[Manager]\nDefaultEnvironment=TZ=UTC0\n", tzEnvironment: "TZ=UTC0\n", tzProfile: "# /etc/profile.d/10-tz.sh\nexport TZ=UTC0\n"} {
			if got, _ := fileText(p, file); got != want {
				t.Errorf("%s: %s = %q, want %q", ex, file, got, want)
			}
		}
		if _, ok := fileText(p, "/etc/localtime"); ok {
			t.Errorf("%s renders /etc/localtime", ex)
		}
	}
	doc, _ := config.Load(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	m.Time = &model.TimeConf{Servers: model.DefaultTimeServers(), TZ: "America/Los_Angeles"}
	if got, _ := fileText(Render(m), tzEnvironment); got != "TZ=America/Los_Angeles\n" {
		t.Errorf("time.tz not used: %q", got)
	}
	// Q-TIME-2: without time.tz, the zone the box's /etc/localtime names (host state, as distro.Attach sets it); time.tz still wins above
	m.Time, m.LocalZone = nil, "Europe/Berlin"
	p := Render(m)
	for file, want := range map[string]string{tzEnvironment: "TZ=Europe/Berlin\n", tzProfile: "# /etc/profile.d/10-tz.sh\nexport TZ=Europe/Berlin\n"} {
		if got, _ := fileText(p, file); got != want {
			t.Errorf("the box's zone: %s = %q, want %q", file, got, want)
		}
	}
}

// R-HA-58. TestHAPin_RHA58_GoZoneDirectoriesAreGos: the zone directories haPinTZ names for Go are the ones this Go's time package searches
// (time.platformZoneSources, unexported: read from GOROOT's source), so a Go upgrade that changes them fails here, not on a hung disk.
func TestHAPin_RHA58_GoZoneDirectoriesAreGos(t *testing.T) {
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skip("no go command:", err)
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "src", "time", "zoneinfo_unix.go"))
	if err != nil {
		t.Skip("no Go source:", err)
	}
	s := string(src)
	i := strings.Index(s, "var platformZoneSources = []string{")
	if i < 0 {
		t.Fatal("platformZoneSources not found in time/zoneinfo_unix.go")
	}
	block := s[i : i+strings.Index(s[i:], "}")]
	got := haPinTZ("UTC0")
	var n int
	for _, ln := range strings.Split(block, "\n")[1:] {
		d := strings.Trim(strings.TrimSpace(ln), `",`)
		if d == "" {
			continue
		}
		n++
		if !slices.Contains(got, "?"+strings.TrimSuffix(d, "/")+"/UTC0") {
			t.Errorf("Go searches %s, haPinTZ does not name it: %v", d, got)
		}
	}
	if n < 3 {
		t.Errorf("only %d directories read from %q", n, block)
	}
}

// R-HA-59: every keepalived instance tracks the persistent hold with weight 0 (FAULT, no shared address), from a file on disk that a reboot keeps.
func TestKeepalived_RHA59_EveryInstanceTracksTheHold(t *testing.T) {
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	n := 0
	for _, f := range exs {
		ex := strings.TrimSuffix(filepath.Base(f), ".yml")
		conf, ok := fileText(renderExample(t, ex), kaConf)
		if !ok {
			continue
		}
		n++
		want := "track_file dmz_held {\n    file \"" + paths.HAHeldFile + "\"\n    weight 0 "
		if !strings.Contains(conf, want) || strings.HasPrefix(paths.HAHeldFile, "/run/") {
			t.Errorf("%s: no on-disk dmz_held track_file with weight 0", ex)
		}
		inst, held := strings.Count(conf, "\nvrrp_instance "), strings.Count(conf, "        dmz_held\n")
		if inst == 0 || held != inst {
			t.Errorf("%s: %d instances, %d track dmz_held", ex, inst, held)
		}
	}
	if n == 0 {
		t.Fatal("no example renders keepalived")
	}
}
