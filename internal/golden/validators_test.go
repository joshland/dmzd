// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// runValidator runs a plan file's Validate command (`%s` = the file) and returns the combined output. nft needs a network namespace it may configure,
// so it is retried under `unshare -rn` when it is refused for want of a privilege.
func runValidator(cmdline, file string) (string, error) {
	argv := strings.Fields(strings.ReplaceAll(cmdline, "%s", file))
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil && strings.Contains(string(out), "Operation not permitted") {
		if _, e := exec.LookPath("unshare"); e == nil {
			out, err = exec.Command("unshare", append([]string{"-rn"}, argv...)...).CombinedOutput()
		}
	}
	return string(out), err
}

// environmentOnly says that a validator's refusal is only about the box it ran on, not about the file: keepalived names interfaces and a track file that a
// CI container does not have, and bird refuses an include fragment (`dmz-vpn.conf`) that defines no protocol of its own.
func environmentOnly(bin, out string) bool {
	var ok *regexp.Regexp
	switch bin {
	case "keepalived":
		ok = regexp.MustCompile(`realpath\(\) error 2|doesn't exist|track file .* not found|Non-existent interface|^\s*$`)
	case "bird":
		ok = regexp.MustCompile(`No protocol is specified|^\s*$`)
	default:
		return false
	}
	for _, l := range strings.Split(out, "\n") {
		// the lines of a run are timestamped by CI, not here; a line that is none of the above is a real finding
		if !ok.MatchString(l) {
			return false
		}
	}
	return true
}

// keaForThisBox names every interface "*": `kea-dhcp4 -t` opens the interfaces the file names, and a CI container has no lan0.
func keaForThisBox(content []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(content, &doc) != nil {
		return content
	}
	if d, ok := doc["Dhcp4"].(map[string]any); ok {
		if ic, ok := d["interfaces-config"].(map[string]any); ok {
			ic["interfaces"] = []any{"*"}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return content
	}
	return out
}

// nftWorks reports whether `nft -c` can check a ruleset that uses what the rendered ones use (counter, ct state, limit) here: a box without the
// netfilter modules or the privilege cannot, and its refusals say nothing about the goldens.
func nftWorks(t *testing.T) bool {
	f := filepath.Join(t.TempDir(), "probe.nft")
	rules := "table inet probe {\n chain c {\n  type filter hook input priority 0; policy accept;\n  ct state established,related counter accept\n  limit rate 5/second accept\n }\n}\n"
	if err := os.WriteFile(f, []byte(rules), 0o600); err != nil {
		return false
	}
	_, err := runValidator("/usr/bin/nft -c -f %s", f)
	return err == nil
}

// TestGoldenValidators_RAPPLY25 (A-4a): the validator each golden file names in its plan (`nft -c -f`, `kea-dhcp4 -t`, `keepalived -t -f`, `bird -p -c`,
// `dnsdist --check-config`, `kresctl validate`) accepts that golden file, for every example. A validator that is not installed skips its files, unless
// DMZD_REQUIRE_VALIDATORS=1 (CI), which makes a missing one an error.
func TestGoldenValidators_RAPPLY25(t *testing.T) {
	require := os.Getenv("DMZD_REQUIRE_VALIDATORS") == "1"
	dirs, _ := filepath.Glob(filepath.Join(refDir(), "golden", "*"))
	sort.Strings(dirs)
	ran := map[string]int{}
	nftOK := nftWorks(t)
	if !nftOK {
		t.Log("nft -c cannot check a ruleset here (no privilege or no netfilter modules): its files are skipped (the rig checks them)")
	}
	for _, dir := range dirs {
		b, err := os.ReadFile(filepath.Join(dir, "plan.json"))
		if err != nil {
			continue
		}
		var meta struct {
			Files map[string]struct {
				Validate *string `json:"validate"`
			} `json:"files"`
		}
		if err := json.Unmarshal(b, &meta); err != nil {
			t.Fatal(err)
		}
		for path, f := range meta.Files {
			if f.Validate == nil || *f.Validate == "" {
				continue
			}
			bin := strings.Fields(*f.Validate)[0]
			if bin == "/usr/bin/nft" && !nftOK {
				continue // a CI container may lack the privilege; the rig's apply runs `nft -c` on every ruleset (R-APPLY-25)
			}
			if _, err := exec.LookPath(bin); err != nil {
				if require {
					t.Errorf("%s: %s is not installed", filepath.Base(dir), bin)
				}
				continue
			}
			src := filepath.Join(dir, plan.FileName(path))
			// the file is validated with the suffix it has on the box (kea and keepalived read a .conf, dnsdist a .conf, kresctl a .yaml)
			tmp := filepath.Join(t.TempDir(), filepath.Base(path))
			content, err := os.ReadFile(src)
			if err != nil {
				t.Errorf("%s: %v", src, err)
				continue
			}
			content = []byte(strings.ReplaceAll(string(content), "@@HA_SECRET@@", "secret12")) // R-APPLY-26: the apply substitutes the secret before it validates
			if bin == "kea-dhcp4" {
				content = keaForThisBox(content)
			}
			if err := os.WriteFile(tmp, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := runValidator(*f.Validate, tmp); err != nil && !environmentOnly(bin, out) {
				t.Errorf("%s %s: %s: %v\n%s", filepath.Base(dir), path, *f.Validate, err, strings.TrimSpace(out))
			}
			ran[bin]++
		}
	}
	t.Logf("validated: %v", ran)
	if require {
		for _, b := range []string{"kea-dhcp4", "keepalived", "bird", "dnsdist", "kresctl"} {
			if ran[b] == 0 {
				t.Errorf("no %s file was validated", b)
			}
		}
	}
}

// TestGoldenValidators_RAPPLY25_ABrokenFileFails: the harness is not vacuous; a broken ruleset is refused by the same runner.
func TestGoldenValidators_RAPPLY25_ABrokenFileFails(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	f := filepath.Join(t.TempDir(), "broken.nft")
	if err := os.WriteFile(f, []byte("table inet t { chain c { this is not nft } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runValidator("/usr/bin/nft -c -f %s", f); err == nil {
		t.Errorf("a broken ruleset was accepted: %s", out)
	}
}

func TestGoldenValidators_RAPPLY25_EnvironmentOnlyIsNarrow(t *testing.T) {
	envOut := "(f: Line 13) realpath() error 2 (No such file or directory) for dmz_maint\n(f: Line 17) WARNING - interface ha0 for vrrp_instance DMZ doesn't exist\nNon-existent interface specified in configuration\n"
	if !environmentOnly("keepalived", envOut) {
		t.Error("the interface and track-file complaints are environment-only")
	}
	if environmentOnly("keepalived", envOut+"(f: Line 9) unknown keyword 'prio'\n") {
		t.Error("a syntax finding must not pass")
	}
	if environmentOnly("kea-dhcp4", "") || environmentOnly("bird", "bird: <FATAL> f:3:1 syntax error\n") {
		t.Error("only the named complaints pass")
	}
}
