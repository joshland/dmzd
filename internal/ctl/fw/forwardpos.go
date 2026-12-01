// SPDX-License-Identifier: GPL-2.0-only

package fw

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// ForwardSpec is the positional form of a forward, `tcp/443`, `udp/5060`, `tcp+udp/53` or a range `tcp/8000-8010` (R-CLI-95): the protocols and the
// WAN port as the model keeps it (an integer, or the string "low-high").
type ForwardSpec struct {
	Protos []string
	Port   any
	Text   string
}

// ParseForwardSpec reads PROTO/PORT. PROTO is tcp, udp or tcp+udp; PORT is 1-65535 or a range low-high (low < high), which the model forwards to
// the same ports.
func ParseForwardSpec(s string) (ForwardSpec, error) {
	proto, pt, ok := strings.Cut(s, "/")
	if !ok {
		return ForwardSpec{}, cli.Errorf("'%s': say PROTO/PORT, e.g. tcp/443, tcp+udp/53 or tcp/8000-8010", s)
	}
	fs := ForwardSpec{Text: s}
	switch proto {
	case "tcp", "udp":
		fs.Protos = []string{proto}
	case "tcp+udp":
		fs.Protos = []string{"tcp", "udp"}
	default:
		return fs, cli.Errorf("'%s': the protocol is tcp, udp or tcp+udp", proto)
	}
	if strings.Contains(pt, "-") {
		if _, _, ok := validate.ForwardPorts(pt); !ok {
			return fs, cli.Errorf("'%s': a port range is low-high, both 1-65535, low below high", pt)
		}
		fs.Port = strings.ReplaceAll(pt, " ", "")
		return fs, nil
	}
	p, err := port(pt)
	if err != nil {
		return fs, err
	}
	fs.Port = p
	return fs, nil
}

func portKey(v any) string { return fmt.Sprint(v) }

// ForwardAdd adds the forwards of spec to HOST[:PORT] in cfg (one entry per protocol). A range goes to the same ports, so a target port with it is
// refused. toPort 0 is "the same port". An entry that exists (same protocol, port and WAN address) is refused.
func ForwardAdd(cfg *config.Map, spec ForwardSpec, to string, toPort int64, wanIP string) (string, error) {
	_, isRange := spec.Port.(string)
	if isRange && toPort != 0 {
		return "", cli.Errorf("a port range is forwarded to the same ports: give the host without :PORT")
	}
	fwm := ctlnet.MapAt(cfg, "firewall")
	if fwm == nil {
		fwm = config.NewMap()
		cfg.Set("firewall", fwm)
	}
	v, _ := fwm.Get("port_forwards")
	pfs, _ := v.([]any)
	for _, proto := range spec.Protos {
		for _, f := range pfs {
			if fm, ok := f.(*config.Map); ok && ctlnet.Str(get(fm, "proto")) == proto && portKey(get(fm, "port")) == portKey(spec.Port) && sameWan(fm, wanIP) {
				return "", cli.Errorf("%s/%v%s is already forwarded to %s", proto, spec.Port, where(wanIP), pyStr(get(fm, "to")))
			}
		}
	}
	for _, proto := range spec.Protos {
		nf := config.NewMap()
		nf.Set("proto", proto)
		nf.Set("port", spec.Port)
		nf.Set("to", to)
		if !isRange {
			if toPort == 0 {
				toPort = spec.Port.(int64)
			}
			nf.Set("to_port", toPort)
		}
		if wanIP != "" {
			nf.Set("wan_ip", wanIP)
		}
		pfs = append(pfs, nf)
	}
	fwm.Set("port_forwards", pfs)
	tp := ""
	if toPort != 0 {
		tp = fmt.Sprintf(":%d", toPort)
	}
	return fmt.Sprintf("forward %s%s -> %s%s", spec.Text, where(wanIP), to, tp), nil
}

// ForwardRm removes the forwards of spec (every protocol of it) from cfg. Without wanIP, a port forwarded on several WAN addresses is refused.
func ForwardRm(cfg *config.Map, spec ForwardSpec, wanIP string) (string, error) {
	fwm := ctlnet.MapAt(cfg, "firewall")
	var v any
	if fwm != nil {
		v, _ = fwm.Get("port_forwards")
	}
	pfs, _ := v.([]any)
	var keep []any
	wans := map[string]bool{}
	hit := 0
	for _, f := range pfs {
		fm, ok := f.(*config.Map)
		match := ok && portKey(get(fm, "port")) == portKey(spec.Port)
		if match {
			match = false
			for _, p := range spec.Protos {
				match = match || ctlnet.Str(get(fm, "proto")) == p
			}
		}
		if match && wanIP != "" && !sameWan(fm, wanIP) {
			match = false
		}
		if match {
			hit++
			wans[fmt.Sprintf("%v", get(fm, "wan_ip"))] = true
			continue
		}
		keep = append(keep, f)
	}
	if hit == 0 {
		return "", cli.Errorf("no forward for %s%s", spec.Text, where(wanIP))
	}
	if wanIP == "" && len(wans) > 1 {
		return "", cli.Errorf("%s is forwarded on several addresses; say which with --wan-ip", spec.Text)
	}
	if len(keep) > 0 {
		fwm.Set("port_forwards", keep)
	} else {
		ctlnet.Pop(cfg, "firewall", "port_forwards")
	}
	return "removed forward " + spec.Text + where(wanIP), nil
}

// ParseForwardTarget reads HOST[:PORT]: an IPv4 address and an optional target port (0: the same).
func ParseForwardTarget(s string) (string, int64, error) {
	host, p, has := strings.Cut(s, ":")
	h, err := ip(host)
	if err != nil {
		return "", 0, err
	}
	if !has {
		return h, 0, nil
	}
	n, err := port(p)
	return h, n, err
}

// ForwardWanIP is the checked --wan-ip value ("" is none).
func ForwardWanIP(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	return ip(s)
}
