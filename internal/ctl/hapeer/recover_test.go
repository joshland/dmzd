// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

const (
	recSecret = "s3cr3tAB"
	recSync   = "0123456789012345678901234567890123456789"
)

func (b *box) put(t *testing.T, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(b.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// healthy gives the box every file recover looks at, with the given secret.
func (b *box) healthy(t *testing.T, secret string) {
	t.Helper()
	b.put(t, "etc/dmz/ha/vrrp.secret", secret, 0o600)
	b.put(t, "etc/dmz/ha/sync.key", recSync, 0o600)
	m, _, err := b.local().model()
	if err != nil {
		t.Fatal(err)
	}
	for _, tn := range m.Tunnels() {
		b.put(t, tn.KeyDir()[1:]+"/private.key", "priv-"+tn.Name+"\n", 0o600)
		b.put(t, tn.KeyDir()[1:]+"/public.key", "pub-"+tn.Name+"\n", 0o644)
	}
	b.put(t, paths.HAPeerPin[1:], "{}", 0o600)
}

func (b *box) recover(t *testing.T, args ...string) (int, string) {
	t.Helper()
	l, err := Collect(b.ctx())
	if err != nil {
		t.Fatal(err)
	}
	b.out.Reset()
	return Render(b.ctx(), l, nil, nil, ""), b.out.String()
}

func TestRecover_RHA54_DiagnosisItemsAndExit(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(t *testing.T, b *box)
		code   int
		expect []string
	}{
		{"healthy", func(t *testing.T, b *box) { b.healthy(t, recSecret) }, 0, []string{"ok       HA secret", "ok       sync key", "Nothing is wrong"}},
		{"secret and sync missing", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			os.Remove(filepath.Join(b.root, "etc/dmz/ha/vrrp.secret"))
			os.Remove(filepath.Join(b.root, "etc/dmz/ha/sync.key"))
		}, 1, []string{"MISSING  HA secret", "MISSING  sync key", "1. Secrets", "dmzctl bootstrap"}},
		{"sync key too short", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			b.put(t, "etc/dmz/ha/sync.key", "short", 0o600)
		}, 1, []string{"DIFFERS  sync key", "at least 32 bytes"}},
		{"secret mode open", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			b.put(t, "etc/dmz/ha/vrrp.secret", recSecret, 0o644)
		}, 1, []string{"DIFFERS  HA secret", "chmod 600"}},
		{"tunnel key missing", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			m, _, _ := b.local().model()
			os.Remove(filepath.Join(b.root, m.Tunnels()[0].KeyDir(), "private.key"))
		}, 1, []string{"MISSING  tunnel " + "wgr0 private"}},
		{"takeover rolled back", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			b.put(t, "var/lib/dmz/takeover-status.json", `{"state":"rolled-back"}`, 0o600)
		}, 1, []string{"DIFFERS  takeover", "3. Apply under the rollback window\n     dmzctl apply --check"}},
		{"ha link missing", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			b.run.On(`^ip -br link show dev ha0`, apply.Result{Code: 1})
		}, 1, []string{"MISSING  ha link ha0", "dmzctl iface list", "dmzctl iface assign ha NIC"}},
		{"ha link present under its kernel name", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			b.run.On(`^ip -br link show dev ha0`, apply.Result{Code: 1})
			m, _, _ := b.local().model()
			b.put(t, "sys/class/net/ens20/address", m.Ha.Link.Mac+"\n", 0o644)
		}, 1, []string{"MISSING  ha link ha0", "is here as ens20, not renamed to ha0 yet", "dmzctl iface rename ha", "dmzctl apply -e dmz_rename_links=true"}},
		{"no pin", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			os.Remove(filepath.Join(b.root, paths.HAPeerPin))
		}, 1, []string{"MISSING  peer pin", "4. Pairing\n     dmzctl ha pair"}},
		{"sealed node named", func(t *testing.T, b *box) {
			b.healthy(t, recSecret)
			os.Remove(filepath.Join(b.root, "etc/dmz/ha/sync.key"))
			b.put(t, "var/lib/dmz/ha/seal.json", `{}`, 0o600)
		}, 1, []string{"sealed", "dmzctl ha seal off"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t, "primary", "fw-a", keyA, pubA)
			tc.setup(t, b)
			code, out := b.recover(t)
			if code != tc.code {
				t.Errorf("exit %d, want %d\n%s", code, tc.code, out)
			}
			for _, w := range tc.expect {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestRecover_RHA54_PlanOrderAndNoSecretContent(t *testing.T) {
	b := newBox(t, "primary", "fw-a", keyA, pubA)
	b.healthy(t, recSecret)
	os.Remove(filepath.Join(b.root, "etc/dmz/ha/sync.key"))
	b.run.On(`^ip -br link show dev ha0`, apply.Result{Code: 1})
	_, out := b.recover(t)
	pos := -1
	for _, h := range []string{"1. Secrets", "2. Links", "3. Apply under the rollback window", "4. Pairing", "5. Check", "dmzctl converged"} {
		i := strings.Index(out, h)
		if i < 0 || i < pos {
			t.Fatalf("step %q missing or out of order (%d after %d):\n%s", h, i, pos, out)
		}
		pos = i
	}
	h := sha256.Sum256([]byte(recSecret))
	if !strings.Contains(out, hex.EncodeToString(h[:])[:12]) {
		t.Errorf("the secret's hash prefix is not shown:\n%s", out)
	}
	for _, leak := range []string{recSecret, "priv-wgr0", hex.EncodeToString(h[:])[:13]} {
		if strings.Contains(out, leak) {
			t.Errorf("output contains %q (content or more than the prefix):\n%s", leak, out)
		}
	}
}

// recoverySession answers --report with the peer box's own report.
type recoverySession struct {
	b     *box
	lines []string
}

func (f *recoverySession) Run(_ context.Context, cmd string, _ []byte, sudo bool) (string, string, error) {
	f.lines = append(f.lines, cmd)
	if !sudo || cmd != RecoverReportCmd {
		return "", "unexpected", os.ErrInvalid
	}
	r, err := Collect(f.b.ctx())
	if err != nil {
		return "", err.Error(), err
	}
	raw, _ := json.Marshal(r)
	return string(raw) + "\n", "", nil
}
func (f *recoverySession) Dest() string { return "192.168.255.2" }
func (f *recoverySession) Close()       {}

func viaRecover(t *testing.T, a, b *box) (int, string) {
	t.Helper()
	l, err := Collect(a.ctx())
	if err != nil {
		t.Fatal(err)
	}
	p, err := fetchReport(a.ctx(), &recoverySession{b: b})
	if err != nil {
		t.Fatal(err)
	}
	a.out.Reset()
	return Render(a.ctx(), l, p, nil, "192.168.255.2"), a.out.String()
}

func TestRecover_RHA54_PeerComparedByHashOnly(t *testing.T) {
	a, b := pairedBoxes(t)
	a.healthy(t, "aaaaaaaa")
	b.healthy(t, "bbbbbbbb")
	a.put(t, "var/lib/dmz/bootstrap/pairing.json", `{"used":5}`, 0o600)
	code, out := viaRecover(t, a, b)
	if code != 1 || !strings.Contains(out, "DIFFERS  secret") {
		t.Errorf("exit %d, want 1 with the secret DIFFERS:\n%s", code, out)
	}
	if !strings.Contains(out, "this node issued the pairing token") {
		t.Errorf("the issuer is not named:\n%s", out)
	}
	if strings.Contains(out, "aaaaaaaa") || strings.Contains(out, "bbbbbbbb") {
		t.Errorf("a secret was printed:\n%s", out)
	}
	// the same secrets on both: nothing wrong, exit 0
	b.healthy(t, "aaaaaaaa")
	if code, out := viaRecover(t, a, b); code != 0 {
		t.Errorf("same hashes: exit %d\n%s", code, out)
	}
}

func TestRecover_RHA55_ConflictPrintsConsoleStepsAndChangesNothing(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, a, b *box)
		want  string
	}{
		{"both primary", func(t *testing.T, a, b *box) {
			b2 := newBox(t, "primary", "fw-b", keyB, pubB)
			*b = *b2
		}, "both nodes are configured as primary"},
		{"serving node joined", func(t *testing.T, a, b *box) {
			a.put(t, "run/dmz/ha.state", "MASTER", 0o644)
			a.put(t, "var/lib/dmz/bootstrap/joined.json", `{"hashes":{}}`, 0o600)
			b.put(t, "var/lib/dmz/bootstrap/pairing.json", `{"used":5}`, 0o600)
		}, "serving (MASTER) but it joined a primary"},
		{"both issued", func(t *testing.T, a, b *box) {
			a.put(t, "var/lib/dmz/bootstrap/pairing.json", `{"used":5}`, 0o600)
			b.put(t, "var/lib/dmz/bootstrap/pairing.json", `{"used":5}`, 0o600)
		}, "both nodes issued a pairing token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pairedBoxes(t)
			a.healthy(t, recSecret)
			b.healthy(t, recSecret)
			tc.setup(t, a, b)
			before := snapshot(t, a.root, b.root)
			code, out := viaRecover(t, a, b)
			if code != 1 {
				t.Errorf("exit %d, want 1", code)
			}
			for _, w := range []string{"I can't tell which node holds the right secret", tc.want, "There is no default", "dmzctl bootstrap --join TOKEN"} {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			if after := snapshot(t, a.root, b.root); after != before {
				t.Errorf("recover changed files:\nbefore %s\nafter  %s", before, after)
			}
			// idempotent: a second run prints the same
			if _, again := viaRecover(t, a, b); again != out {
				t.Errorf("the second run differs:\n%s\n---\n%s", out, again)
			}
			if len(a.run.Ran("systemctl")) != 0 || len(a.run.Ran("keepalived")) != 0 {
				t.Errorf("recover ran a service command: %v", a.run.Log)
			}
		})
	}
}

func TestRecover_RHA55_NoConflictNoRefusalWithoutPeer(t *testing.T) {
	b := newBox(t, "secondary", "fw-b", keyB, pubB)
	b.healthy(t, recSecret)
	b.put(t, "run/dmz/ha.state", "MASTER", 0o644)
	b.put(t, "var/lib/dmz/bootstrap/joined.json", `{"hashes":{}}`, 0o600)
	code, out := b.recover(t)
	if code != 1 || !strings.Contains(out, "I can't tell which node holds the right secret") {
		t.Errorf("a serving node that is not the issuer: exit %d\n%s", code, out)
	}
}

// snapshot is every file of the roots with its mode and content, as one string.
func snapshot(t *testing.T, roots ...string) string {
	t.Helper()
	var s bytes.Buffer
	for _, r := range roots {
		_ = filepath.Walk(r, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				raw, _ := os.ReadFile(p)
				s.WriteString(p + " " + fi.Mode().String() + " " + string(raw) + "\n")
			}
			return nil
		})
	}
	return s.String()
}
