// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestDifferential_AgainstTheFormula drives the Go Machine and the formula's Python Machine (dmz/haguard.py) with the same random scripted
// event sequences and the same clock and compares, after every step, the status JSON (11.10.3), the flap state JSON (11.10.4), the phase, hold,
// reason, the wanted actions, the log lines and the answers of the commands; it also compares the channel signatures (11.10.1). It is skipped when
// python3 or the formula checkout is missing (set FORMULA for another location).

type dObs struct {
	Peer        map[string]any `json:"peer"`
	HAPing      bool           `json:"ha_ping"`
	LANPing     bool           `json:"lan_ping"`
	WitnessPing *bool          `json:"witness_ping"`
	VRRP        *string        `json:"vrrp"`
	CTDone      bool           `json:"ct_done"`
	LeaseDone   bool           `json:"lease_done"`
	Kea         *string        `json:"kea"`
}

type dSettings struct {
	Role    string `json:"role"`
	Witness bool   `json:"witness"`
	Mode    string `json:"mode"`
	Delay   int    `json:"delay"`
	Window  string `json:"window"`
	Max     int    `json:"max"`
	Period  int    `json:"period"`
}

type dStep struct {
	T        float64    `json:"t"`
	Op       string     `json:"op"`
	Obs      *dObs      `json:"obs,omitempty"`
	Settings *dSettings `json:"settings,omitempty"`
}

type dSeq struct {
	Settings dSettings `json:"settings"`
	T0       float64   `json:"t0"`
	Steps    []dStep   `json:"steps"`
}

type dSig struct {
	Key    string `json:"key"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body"`
	TS     int64  `json:"ts"`
	Status int    `json:"status"`
}

type dRec struct {
	Status string   `json:"status"`
	Dump   string   `json:"dump"`
	Hold   bool     `json:"hold"`
	Phase  string   `json:"phase"`
	Reason string   `json:"reason"`
	Want   []string `json:"want"`
	Events []string `json:"events"`
	Res    any      `json:"res"`
}

func strp(s string) *string { return &s }

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.Intn(len(xs))] }

func randSettings(r *rand.Rand) dSettings {
	return dSettings{Role: pick(r, "primary", "primary", "secondary"), Witness: r.Intn(3) == 0, Mode: pick(r, "delay", "delay", "manual", "window"),
		Delay: pick(r, 30, 60, 300), Window: pick(r, "03:00-04:00", "23:30-01:15", "00:00-23:59"), Max: pick(r, 1, 2, 3), Period: pick(r, 60, 600, 3600)}
}

func randObs(r *rand.Rand, o dObs) dObs {
	for range 1 + r.Intn(2) {
		switch r.Intn(9) {
		case 0:
			o.Peer = pick(r, nil, map[string]any{"vrrp": "MASTER", "ready": true}, map[string]any{"vrrp": "BACKUP", "ready": true},
				map[string]any{"vrrp": "BACKUP", "ready": false}, map[string]any{"vrrp": "FAULT", "ready": false}, map[string]any{"vrrp": nil, "ready": false})
		case 1:
			o.HAPing = r.Intn(2) == 0
		case 2:
			o.LANPing = r.Intn(2) == 0
		case 3:
			o.WitnessPing = pick(r, nil, boolp(true), boolp(false))
		case 4, 5:
			o.VRRP = pick(r, nil, strp("MASTER"), strp("BACKUP"), strp("BACKUP"), strp("FAULT"), strp("STOP"))
		case 6:
			o.CTDone = r.Intn(2) == 0
		case 7:
			o.LeaseDone = r.Intn(2) == 0
		case 8:
			o.Kea = pick(r, strp("n/a"), strp("waiting"), strp("syncing"), strp("hot-standby"), nil)
		}
	}
	return o
}

func toObs(d dObs) Obs {
	o := Obs{HAPing: d.HAPing, LANPing: d.LANPing, WitnessPing: d.WitnessPing, CTDone: d.CTDone, LeaseDone: d.LeaseDone}
	if d.Peer != nil {
		p := &PeerState{}
		if v, ok := d.Peer["vrrp"].(string); ok {
			p.VRRP = v
		}
		p.Ready, _ = d.Peer["ready"].(bool)
		o.Peer = p
	}
	if d.VRRP != nil {
		o.VRRP = *d.VRRP
	}
	switch {
	case d.Kea == nil:
		o.Kea = KeaUnreadable
	case *d.Kea != "n/a":
		o.Kea = *d.Kea
	}
	return o
}

func toSettings(d dSettings) Settings {
	return Settings(d)
}

func goRun(seq dSeq) []dRec {
	m := NewMachine(seq.T0, toSettings(seq.Settings), gmt, false)
	var recs []dRec
	for _, st := range seq.Steps {
		var res any
		switch st.Op {
		case "step":
			m.Step(st.T, toObs(*st.Obs))
		case "takeback_cmd":
			ok, msg := m.TakebackCmd(st.T)
			res = []any{ok, msg}
		case "release":
			ok, msg := m.OnReleaseRequest(st.T)
			res = []any{ok, msg}
		case "reset":
			m.Reset()
		case "stop":
			m.Stopping = true
		case "reconfigure":
			ch := m.Reconfigure(toSettings(*st.Settings))
			r := make([]any, len(ch))
			for i, c := range ch {
				r[i] = c
			}
			res = r
		}
		w := m.Want
		if w == nil {
			w = []string{}
		}
		ev := m.Events
		if ev == nil {
			ev = []string{}
		}
		recs = append(recs, dRec{Status: m.Status(st.T).JSON(), Dump: m.Dump().JSON(), Hold: m.Hold, Phase: m.Phase, Reason: m.Reason, Want: w,
			Events: append([]string{}, ev...), Res: res})
		m.Events = nil
	}
	return recs
}

func genSeq(r *rand.Rand) dSeq {
	s := randSettings(r)
	seq := dSeq{Settings: s, T0: float64(86400*(200+r.Intn(3))) + float64(r.Intn(24*3600)) + pick(r, 0.0, 0.25, 0.5)}
	t := seq.T0
	o := dObs{WitnessPing: nil}
	if s.Witness {
		o.WitnessPing = boolp(false)
	}
	cur := s
	for range 450 {
		t += pick(r, 1.0, 1.0, 1.0, 1.0, 1.0, 2.0, 7.0, 30.0, 61.0, 400.0, 3000.0, 20000.0)
		switch x := r.Intn(100); {
		case x < 3:
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "takeback_cmd"})
		case x < 5:
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "release"})
		case x < 6:
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "reset"})
		case x < 7 && r.Intn(3) == 0:
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "stop"})
		case x < 9:
			n := randSettings(r)
			n.Role = cur.Role // the formula applies a changed role from the next decision on; both implementations do the same, keep it rare
			if r.Intn(5) == 0 {
				n.Role = pick(r, "primary", "secondary")
			}
			cur = n
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "reconfigure", Settings: &n})
		default:
			if r.Intn(4) != 0 {
				o = randObs(r, o)
			}
			oo := o
			seq.Steps = append(seq.Steps, dStep{T: t, Op: "step", Obs: &oo})
		}
	}
	return seq
}

func formulaDir(t *testing.T) string {
	if d := os.Getenv("FORMULA"); d != "" {
		return d
	}
	d, err := filepath.Abs(filepath.Join("..", "..", "..", "dmz-formula"))
	if err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat(filepath.Join(d, "dmz", "haguard.py")); err != nil {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	return d
}

func TestDifferential_AgainstTheFormula(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	formula := formulaDir(t)
	r := rand.New(rand.NewSource(20261027))
	var seqs []dSeq
	for range 60 {
		seqs = append(seqs, genSeq(r))
	}
	var sigs []dSig
	for i := range 50 {
		body := make([]byte, r.Intn(40))
		r.Read(body)
		sigs = append(sigs, dSig{Key: strings.Repeat("k", 32+i), Method: pick(r, "GET", "POST"), Path: pick(r, "/state", "/lease", "/release"),
			Body: base64.StdEncoding.EncodeToString(body), TS: 1761400000 + int64(r.Intn(1000)), Status: pick(r, 200, 403, 404)})
	}
	in, err := json.Marshal(map[string]any{"sequences": seqs, "sigs": sigs})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", filepath.Join("testdata", "pymachine.py"), formula)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Skipf("the formula's Python could not run (%v): %s", err, stderr.String())
	}
	var py struct {
		Sequences [][]dRec `json:"sequences"`
		Sigs      []struct{ Req, Resp string }
	}
	if err := json.Unmarshal(raw, &py); err != nil {
		t.Fatal(err)
	}
	phases := map[string]int{}
	for i, seq := range seqs {
		got := goRun(seq)
		for j := range got {
			phases[got[j].Phase]++
			want := py.Sequences[i][j]
			if want.Want == nil {
				want.Want = []string{}
			}
			if want.Events == nil {
				want.Events = []string{}
			}
			// JSON round trip of the answers (Python lists, Go slices)
			gb, _ := json.Marshal(got[j])
			wb, _ := json.Marshal(want)
			if !reflect.DeepEqual(gb, wb) {
				t.Fatalf("sequence %d step %d (%+v) differs:\n go: %s\n py: %s", i, j, seq.Steps[j], gb, wb)
			}
		}
	}
	for _, p := range []string{"listen", "sync", "ready", "takeback", "yield", "link_down", "wait_primary", "wait_witness"} {
		if phases[p] == 0 {
			t.Errorf("the random scripts never reached phase %s: %v", p, phases)
		}
	}
	for i, s := range sigs {
		body, _ := base64.StdEncoding.DecodeString(s.Body)
		rq := SignRequest([]byte(s.Key), s.Method, s.Path, body, s.TS)
		rs := SignResponse([]byte(s.Key), s.Status, body, s.TS, rq)
		if rq != py.Sigs[i].Req || rs != py.Sigs[i].Resp {
			t.Fatalf("signature %d differs", i)
		}
	}
	t.Logf("%d sequences, phases reached: %v", len(seqs), phases)
}
