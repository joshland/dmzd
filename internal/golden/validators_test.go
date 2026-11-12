// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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
	if !nftOK && !require {
		t.Log("nft -c cannot check a ruleset here (no privilege or no netfilter modules): its files are skipped")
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
			if bin == "/usr/bin/nft" && !nftOK && !require {
				continue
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
			if err := os.WriteFile(tmp, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := runValidator(*f.Validate, tmp); err != nil {
				t.Errorf("%s %s: %s: %v\n%s", filepath.Base(dir), path, *f.Validate, err, strings.TrimSpace(out))
			}
			ran[bin]++
		}
	}
	t.Logf("validated: %v", ran)
	if require && ran["/usr/bin/nft"] == 0 {
		t.Error("no nft file was validated")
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
