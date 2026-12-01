// SPDX-License-Identifier: GPL-2.0-only

package change

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func example(t *testing.T) string {
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func runIt(t *testing.T, root string, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, argv)
	return rc, out.String(), errb.String()
}

func put(t *testing.T, root, content string) string {
	t.Helper()
	p := paths.RP(root, paths.Config)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

// R-CLI-91: `change --check` validates and prints the plan and changes nothing; an invalid file stops before any plan; a word that is no file or
// subcommand says so; `change keep` is the confirm and says so when no daemon runs.
func TestChange_RCLI91_CheckValidateAndKeep(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, example(t))
	rc, out, e := runIt(t, root, "change", "--check")
	if rc != 0 || !strings.Contains(out, "OK") || !strings.Contains(out, "changed=") {
		t.Fatalf("--check: %d\n%s\n%s", rc, out, e)
	}
	if _, err := os.Stat(paths.RP(root, "/etc/nftables.conf")); err == nil {
		t.Error("--check wrote a file")
	}
	bad := filepath.Join(t.TempDir(), "bad.yml")
	_ = os.WriteFile(bad, []byte("not: [valid"), 0o600)
	if rc, out, e = runIt(t, root, "change", bad, "--check"); rc == 0 || strings.Contains(out, "changed=") {
		t.Errorf("an invalid file went on to a plan: %d\n%s\n%s", rc, out, e)
	}
	if rc, _, e = runIt(t, root, "change", "kep"); rc == 0 || !strings.Contains(e, "kep") || !strings.Contains(e, "subcommand") {
		t.Errorf("an unknown word: %d %s", rc, e)
	}
	if rc, _, e = runIt(t, root, "change", "keep"); rc == 0 || !strings.Contains(e, "daemon is not running") {
		t.Errorf("keep without a daemon: %d %s", rc, e)
	}
	if b, _ := os.ReadFile(cfg); string(b) != example(t) {
		t.Error("gateway.yml changed")
	}
}

// R-CLI-93: the object edits under `change` are the writes only (add, rm), never the readers, and a flag form works as under the old name.
func TestChange_RCLI93_ObjectEditsAreWritesOnly(t *testing.T) {
	var got []string
	var walk func(s *cli.Spec, p string)
	walk = func(s *cli.Spec, p string) {
		for _, sub := range s.Subs {
			q := strings.TrimSpace(p + " " + sub.Name)
			if sub.Run != nil {
				got = append(got, q)
			}
			walk(sub, q)
		}
	}
	walk(Spec(), "")
	want := "address add,address rm,dns host add,dns host rm,dns zone add,dns zone rm,forward add,forward rm,keep,reserve add,snat add,snat rm,zone add"
	if strings.Join(sortedCopy(got), ",") != want {
		t.Errorf("commands under change:\n got %v\nwant %s", got, want)
	}
	root := t.TempDir()
	cfg := put(t, root, example(t))
	rc, out, e := runIt(t, root, "change", "forward", "add", "--proto", "udp", "--port", "5060", "--to", "10.10.0.10", "--no-apply")
	if rc != 0 || !strings.Contains(out, "5060") {
		t.Fatalf("forward add: %d\n%s\n%s", rc, out, e)
	}
	if b, _ := os.ReadFile(cfg); !strings.Contains(string(b), "5060") {
		t.Error("the forward is not in gateway.yml")
	}
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

// R-CLI-96: --stage validates and keeps a draft and applies nothing; --check with no file shows the draft's plan; `change` with no file applies the
// draft and removes it; an invalid file is not staged; --discard drops a draft.
func TestStage_RCLI96_DraftThenApply(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, example(t))
	next := filepath.Join(t.TempDir(), "next.yml")
	_ = os.WriteFile(next, []byte(strings.Replace(example(t), "hostname: fw-a", "hostname: fw-b", 1)), 0o600)
	draft := draftFile(&cli.Ctx{Env: func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}})
	if rc, _, e := runIt(t, root, "change", "--stage"); rc == 0 || !strings.Contains(e, "FILE") {
		t.Errorf("--stage without a file: %d %s", rc, e)
	}
	bad := filepath.Join(t.TempDir(), "bad.yml")
	_ = os.WriteFile(bad, []byte("not: [valid"), 0o600)
	if rc, _, _ := runIt(t, root, "change", bad, "--stage"); rc == 0 {
		t.Error("an invalid file was staged")
	}
	if _, err := os.Stat(draft); err == nil {
		t.Fatal("a draft exists after a refusal")
	}
	if rc, out, e := runIt(t, root, "change", next, "--stage"); rc != 0 || !strings.Contains(out, "staged") {
		t.Fatalf("stage: %d %s %s", rc, out, e)
	}
	if b, _ := os.ReadFile(cfg); string(b) != example(t) {
		t.Error("--stage changed gateway.yml")
	}
	if rc, out, e := runIt(t, root, "change", "--check"); rc != 0 || !strings.Contains(out, "staged draft") {
		t.Errorf("--check of the draft: %d %s %s", rc, out, e)
	}
	if rc, _, _ := runIt(t, root, "change", "--discard"); rc != 0 {
		t.Error("discard")
	}
	if _, err := os.Stat(draft); err == nil {
		t.Error("--discard left the draft")
	}
	_, _, _ = runIt(t, root, "change", next, "--stage")
	if rc, out, e := runIt(t, root, "change", "--yes"); rc != 0 || !strings.Contains(out, "applying the staged draft") {
		t.Fatalf("apply the draft: %d %s %s", rc, out, e)
	}
	if b, _ := os.ReadFile(cfg); !strings.Contains(string(b), "fw-b") {
		t.Errorf("the draft was not installed:\n%s", b)
	}
	if _, err := os.Stat(draft); err == nil {
		t.Error("the applied draft is still there")
	}
}
