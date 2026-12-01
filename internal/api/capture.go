// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/capture"
)

// R-AI-13 (Q-AI-2): POST /v1/capture runs one bounded, targeted tcpdump on the box from typed fields (internal/capture, R-AI-12) and answers with a summary,
// never a pcap. The scope is `capture` (R-API-2). One capture runs at a time; a second answers 429. The process is killed at max_seconds plus 2 s. Addresses are
// returned as seen: the admin asked for those hosts, and the redaction of dmz-mcp (R-AI-2) removes secrets, not addresses.

// CaptureMaxReturned is the number of packets the answer carries; the findings are computed on every packet read (at most capture.MaxPackets).
const CaptureMaxReturned = 100

// CaptureRequest is the typed body of POST /v1/capture.
type CaptureRequest struct {
	Interface  string   `json:"interface"`
	Hosts      []string `json:"hosts,omitempty"`
	Ports      []int    `json:"ports,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Direction  string   `json:"direction,omitempty"`
	MaxPackets int      `json:"max_packets,omitempty"`
	MaxSeconds int      `json:"max_seconds,omitempty"`
	SnapLen    int      `json:"snap_len,omitempty"`
}

// CapturePacket is one packet of the answer (headers only).
type CapturePacket struct {
	Time      float64 `json:"time"`
	Interface string  `json:"interface"`
	Direction string  `json:"direction,omitempty"`
	Protocol  string  `json:"protocol"`
	Src       string  `json:"src"`
	Dst       string  `json:"dst"`
	SrcPort   int     `json:"src_port,omitempty"`
	DstPort   int     `json:"dst_port,omitempty"`
	Flags     string  `json:"flags,omitempty"`
	Length    int     `json:"length"`
	ICMP      string  `json:"icmp,omitempty"`
}

// CaptureAnswer is the answer of POST /v1/capture.
type CaptureAnswer struct {
	Interface   string            `json:"interface"`
	Role        string            `json:"role"`
	PacketCount int               `json:"packet_count"` // packets read, which the findings are computed on
	Packets     []CapturePacket   `json:"packets"`      // at most CaptureMaxReturned
	Truncated   bool              `json:"truncated"`    // more packets were read than are returned
	Findings    []capture.Finding `json:"findings"`
}

// CaptureError is a refusal with the status that says whose fault it is.
type CaptureError struct {
	Code int
	Msg  string
}

func (e *CaptureError) Error() string { return e.Msg }

// captureRoles are the interfaces of the model by role: the WAN and every LAN zone.
func (s *Service) captureRoles() (known []string, roles map[string]capture.Role, err error) {
	m, err := s.currentModel()
	if err != nil {
		return nil, nil, err
	}
	roles = map[string]capture.Role{}
	if m.Wan != nil && m.Wan.Name != "" {
		roles[m.Wan.Name] = capture.WAN
	}
	for _, l := range m.Lans {
		if l != nil && l.Name != "" {
			roles[l.Name] = capture.LAN
		}
	}
	for n := range roles {
		known = append(known, n)
	}
	return known, roles, nil
}

// Capture validates the request against the model's interfaces, runs the capture and analyses it. fields receives what the audit line records.
func (s *Service) Capture(ctx context.Context, req CaptureRequest, fields map[string]any) (*CaptureAnswer, error) {
	spec := capture.Spec{Interface: req.Interface, Ports: req.Ports, Proto: req.Protocol, Direction: req.Direction,
		MaxPackets: req.MaxPackets, MaxSeconds: req.MaxSeconds, SnapLen: req.SnapLen}
	for _, h := range req.Hosts {
		a, err := netip.ParseAddr(strings.TrimSpace(h))
		if err != nil {
			return nil, &CaptureError{http.StatusUnprocessableEntity, fmt.Sprintf("host %q is not an IP address", h)}
		}
		spec.Hosts = append(spec.Hosts, a)
	}
	fields["capture_interface"], fields["capture_hosts"], fields["capture_ports"] = req.Interface, req.Hosts, req.Ports
	fields["capture_proto"], fields["capture_direction"] = spec.Proto, spec.Direction
	fields["capture_max_packets"], fields["capture_max_seconds"], fields["capture_snap_len"] = spec.MaxPackets, spec.MaxSeconds, spec.SnapLen
	known, roles, err := s.captureRoles()
	if err != nil {
		return nil, err
	}
	argv, err := spec.Argv(known)
	if err != nil {
		return nil, &CaptureError{http.StatusUnprocessableEntity, err.Error()}
	}
	if !s.captureBusy.TryLock() {
		return nil, &CaptureError{http.StatusTooManyRequests, "another capture is running: one capture runs at a time, try again in a few seconds"}
	}
	defer s.captureBusy.Unlock()
	run := s.CaptureRunner
	if run == nil {
		run = apply.OSRunner{}
	}
	cctx, cancel := context.WithTimeout(ctx, spec.Timeout())
	defer cancel()
	res := run.Run(cctx, apply.Cmd{Argv: argv})
	if res.Err != nil {
		return nil, &CaptureError{http.StatusBadGateway, "tcpdump could not be started: " + res.Err.Error()}
	}
	if res.Code != 0 && cctx.Err() == nil { // a capture ended by the time limit is killed and is not a failure
		msg := strings.TrimSpace(res.Stderr)
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		return nil, &CaptureError{http.StatusBadGateway, fmt.Sprintf("tcpdump failed (exit %d): %s", res.Code, msg)}
	}
	pkts := capture.ParseOutput(strings.NewReader(res.Stdout), spec.Interface, req.Direction, capture.MaxPackets)
	findings := capture.Analyse(pkts, roles)
	if findings == nil {
		findings = []capture.Finding{}
	}
	ans := &CaptureAnswer{Interface: spec.Interface, Role: string(roles[spec.Interface]), PacketCount: len(pkts), Findings: findings, Packets: []CapturePacket{}}
	for i, p := range pkts {
		if i >= CaptureMaxReturned {
			ans.Truncated = true
			break
		}
		ans.Packets = append(ans.Packets, CapturePacket{Time: p.Time, Interface: p.Iface, Direction: p.Dir, Protocol: p.Proto, Src: p.Src.String(), Dst: p.Dst.String(),
			SrcPort: p.SrcPort, DstPort: p.DstPort, Flags: p.Flags, Length: p.Length, ICMP: p.ICMP})
	}
	ids := []string{}
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	fields["capture_packets"], fields["capture_findings"] = len(pkts), ids
	return ans, nil
}

func captureRoute(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte) {
	mux.HandleFunc("POST /v1/capture", func(w http.ResponseWriter, r *http.Request) {
		var req CaptureRequest
		dec := json.NewDecoder(bytes.NewReader(body(r)))
		dec.DisallowUnknownFields() // a client sends typed fields, never a tcpdump expression (R-AI-12)
		if err := dec.Decode(&req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		fields := map[string]any{}
		ans, err := s.Capture(r.Context(), req, fields)
		auditFields(r, fields) // one audit line per capture, refusals included (R-SEC-37)
		var ce *CaptureError
		switch {
		case errors.As(err, &ce):
			reply(w, ce.Code, map[string]any{"error": ce.Msg})
		case err != nil:
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		default:
			reply(w, 200, ans)
		}
	})
}
