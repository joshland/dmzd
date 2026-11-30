// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// box is one node in a scratch root: the HA example as its document, its own pair key, a fake runner for wg and ip.
type box struct {
	root string
	run  *apply.FakeRunner
	out  *bytes.Buffer
	now  time.Time
	pub  string
}

func (b *box) ctx() *cli.Ctx {
	vars := map[string]string{"DMZ_ROOT": b.root}
	return &cli.Ctx{Prog: "dmzctl", Stdout: b.out, Stderr: b.out, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: b.run,
		Now: func() time.Time { return b.now }, Ctx: context.Background()}
}

func (b *box) local() *Local { return &Local{C: b.ctx()} }

func newBox(t *testing.T, role, name, wgPriv, wgPub string) *box {
	t.Helper()
	root := t.TempDir()
	doc, err := os.ReadFile("../../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(doc), "role: primary", "role: "+role, 1)
	text = strings.Replace(text, "hostname: ", "hostname: "+name+"\n_was_hostname: ", 1)
	text = strings.Replace(text, "\n_was_hostname: ", "\n# ", 1)
	for _, d := range []string{"etc/dmz", "var/lib/dmz/ha"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/gateway.yml"), []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	priv, pub, err := pairing.NewKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, paths.HAPairKey), []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := &apply.FakeRunner{}
	run.On(`^wg genkey$`, apply.Result{Stdout: wgPriv + "\n"})
	run.On(`^wg pubkey$`, apply.Result{Stdout: wgPub + "\n"})
	return &box{root: root, run: run, out: &bytes.Buffer{}, now: time.Now(), pub: pub}
}

// pin makes b pin other's pair key.
func (b *box) pin(t *testing.T, other *box) {
	t.Helper()
	if err := pairing.SavePin(filepath.Join(b.root, paths.HAPeerPin), pairing.Pin{Peer: other.pub, At: 1, Source: "confirmed"}); err != nil {
		t.Fatal(err)
	}
}

const (
	keyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	pubA = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	keyB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	pubB = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
)

func pairedBoxes(t *testing.T) (*box, *box) {
	a, b := newBox(t, "primary", "fw-a", keyA, pubA), newBox(t, "secondary", "fw-b", keyB, pubB)
	a.pin(t, b)
	b.pin(t, a)
	return a, b
}

func TestExchange_RCLI84_SealedToThePinnedPeerOnly(t *testing.T) {
	a, b := pairedBoxes(t)
	ctx := context.Background()
	offer, err := a.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-b", Paths: []string{"lan", "ha"}})
	if err != nil {
		t.Fatal(err)
	}
	// R-OVL-2 (Q-OVL-1): one node key, sent for every path
	if offer.Public.WGKeys["lan"] != pubA || offer.Public.WGKeys["ha"] != pubA || len(offer.Public.CertSHA256) != 64 || !offer.Created {
		t.Fatalf("offer %+v", offer.Public)
	}
	if _, err := os.Stat(filepath.Join(a.root, "etc/dmz/admin/overlay.key")); err != nil {
		t.Errorf("the overlay key was not made as the apply makes it: %v", err)
	}
	if n := len(a.run.Ran("wg genkey")); n != 1 {
		t.Errorf("wg genkey ran %d times, want once for the node", n)
	}
	got, err := b.local().Accept(ctx, AcceptReq{Sealed: offer.Sealed, Nonce: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.CertSHA256 != offer.Public.CertSHA256 || got.WGKeys["lan"] != pubA || got.TokenHash != offer.Public.TokenHash {
		t.Errorf("opened %+v, sent %+v", got, offer.Public)
	}
	// refusals: another nonce, an old blob, a sender that is not the pinned peer
	if _, err := b.local().Accept(ctx, AcceptReq{Sealed: offer.Sealed, Nonce: "n2"}); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("another run's blob: %v", err)
	}
	late := *b
	late.now = b.now.Add(11 * time.Minute)
	if _, err := late.local().Accept(ctx, AcceptReq{Sealed: offer.Sealed, Nonce: "n1"}); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("an old blob: %v", err)
	}
	stranger := newBox(t, "primary", "fw-x", keyA, pubA)
	stranger.pin(t, b) // it seals to b, but b pins a
	so, err := stranger.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-b", Paths: []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.local().Accept(ctx, AcceptReq{Sealed: so.Sealed, Nonce: "n1"}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a blob from a node that is not the pinned peer: %v", err)
	}
}

// fakeSession is the ssh session to b, answered in-process by b's `--respond`; it records every command line and stdin.
type fakeSession struct {
	b     *box
	lines []string
	stdin [][]byte
}

func (f *fakeSession) Run(_ context.Context, cmd string, stdin []byte, sudo bool) (string, string, error) {
	f.lines = append(f.lines, cmd)
	f.stdin = append(f.stdin, stdin)
	if !sudo || cmd != RespondCmd {
		return "", "unexpected", os.ErrInvalid
	}
	c := f.b.ctx()
	var out bytes.Buffer
	c.Stdin, c.Stdout = bytes.NewReader(stdin), &out
	if rc := respond(c); rc != 0 {
		return out.String(), "respond failed", os.ErrInvalid
	}
	return out.String(), "", nil
}

func (f *fakeSession) Dest() string { return "192.168.255.2" }
func (f *fakeSession) Close()       {}

func TestTokens_RCLI84_MadeWhereCheckedNeverPrintedOrJournaled(t *testing.T) {
	a, b := pairedBoxes(t)
	ctx := context.Background()
	sess := &fakeSession{b: b}
	var said bytes.Buffer
	remote := NewRemote(sess, func(f string, v ...any) { said.WriteString(strings.TrimSpace(f) + "\n") })
	// the secondary makes the token the primary will use toward it, and the primary's file gets it
	so, err := remote.Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-a", Paths: []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.local().Accept(ctx, AcceptReq{Sealed: so.Sealed, Nonce: "n1"}); err != nil {
		t.Fatal(err)
	}
	tokB, err := (&api.Tokens{Path: filepath.Join(b.root, TokensPath)}).List()
	if err != nil || len(tokB) != 1 || tokB[0].Name != "peer-fw-a" || tokB[0].Scope != api.PeerScope || tokB[0].Hash != so.Public.TokenHash {
		t.Fatalf("the secondary's token store: %+v %v", tokB, err)
	}
	if tokA, _ := (&api.Tokens{Path: filepath.Join(a.root, TokensPath)}).List(); len(tokA) != 0 {
		t.Errorf("the primary made a token for itself: %+v", tokA)
	}
	tf := filepath.Join(a.root, TokenFile)
	st, err := os.Stat(tf)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	if dst, _ := os.Stat(filepath.Dir(tf)); dst.Mode().Perm() != 0o700 {
		t.Errorf("token directory mode %v", dst.Mode().Perm())
	}
	raw, _ := os.ReadFile(tf)
	secret := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(secret, "dmzt_") || sha256hex(secret) != so.Public.TokenHash {
		t.Fatalf("token file holds %q", secret)
	}
	for what, text := range map[string]string{"a command line": strings.Join(sess.lines, "\n"), "the stdin": string(bytes.Join(sess.stdin, nil)),
		"the output": a.out.String() + b.out.String() + said.String()} {
		if strings.Contains(text, secret) {
			t.Errorf("the token is in %s", what)
		}
	}
	for _, r := range [][]string{a.run.Log, b.run.Log} {
		for _, l := range r {
			if strings.Contains(l, "dmzd token") || strings.Contains(l, secret) {
				t.Errorf("a command that the journal would record: %s", l)
			}
		}
	}
	// a second run keeps it: the primary's file holds a token the secondary issued
	again, err := remote.Prepare(ctx, PrepareReq{Nonce: "n2", PeerName: "fw-a", Paths: []string{"lan"}, Keep: so.Public.TokenHash})
	if err != nil || again.Created || again.Public.TokenHash != so.Public.TokenHash {
		t.Fatalf("kept: %+v %v", again, err)
	}
	if _, err := a.local().Accept(ctx, AcceptReq{Sealed: again.Sealed, Nonce: "n2"}); err != nil {
		t.Errorf("a kept token is accepted: %v", err)
	}
	if l, _ := (&api.Tokens{Path: filepath.Join(b.root, TokensPath)}).List(); len(l) != 1 {
		t.Errorf("a second run made a token: %+v", l)
	}
}

// TestUndo_RCLI86_TeardownOnANode: the live wgadm devices are deleted, the peer tokens for the other node revoked (others stay) and the token file removed.
func TestUndo_RCLI86_TeardownOnANode(t *testing.T) {
	a, _ := pairedBoxes(t)
	tk := &api.Tokens{Path: filepath.Join(a.root, TokensPath)}
	_, _, _ = tk.Create("peer-fw-b", api.PeerScope)
	_, _, _ = tk.Create("prometheus", "read")
	if err := os.MkdirAll(filepath.Join(a.root, "etc/dmz/peer"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(a.root, TokenFile), []byte("dmzt_x\n"), 0o600)
	a.run.On(`^ip -j addr show$`, apply.Result{Stdout: `[{"ifname":"lan0","addr_info":[]},{"ifname":"wgadm-lan","addr_info":[{"local":"fd5a:1c2d:3e4f::1"}]}]`})
	if err := a.local().Teardown(context.Background(), "fw-b"); err != nil {
		t.Fatal(err)
	}
	if len(a.run.Ran("ip link del dev wgadm-lan")) != 1 || len(a.run.Ran("ip link del dev lan0")) != 0 {
		t.Errorf("devices: %v", a.run.Log)
	}
	if l, _ := tk.List(); len(l) != 1 || l[0].Name != "prometheus" {
		t.Errorf("tokens left: %+v", l)
	}
	if _, err := os.Stat(filepath.Join(a.root, TokenFile)); !os.IsNotExist(err) {
		t.Errorf("the token file is still there: %v", err)
	}
}
