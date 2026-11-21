// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/probe"
)

// Caps is what a target can do (R-WEB-57). The page and the console offer only what the session's targets can do.
type Caps struct {
	CanInstall   bool // write /etc/dmz/gateway.yml here under sudo and take the machine over
	CanProbe     bool // read a node through the probe login
	CanWritePlan bool // write a Terraform plan directory
}

// Union is the capabilities of both.
func (c Caps) Union(o Caps) Caps {
	return Caps{c.CanInstall || o.CanInstall, c.CanProbe || o.CanProbe, c.CanWritePlan || o.CanWritePlan}
}

// FlowTarget (the spec's Target; that name is the install path constant) is where the flow ends (R-WEB-57). The state machine, the editors and the checks do not depend on it.
type FlowTarget interface {
	Name() string
	Can() Caps
}

// NodeTarget is this machine: it installs the reviewed draft with `sudo dmzd-webbs install` (R-WEB-8, R-WEB-33).
type NodeTarget struct {
	Self    string                    // path of the dmzd-webbs binary
	RunSudo func(argv []string) error // runs a command attached to the terminal (the console reader paused: R-WEB-39)
}

// Name is the target's name.
func (NodeTarget) Name() string { return "node" }

// Can installs; it does not probe or write a plan.
func (NodeTarget) Can() Caps { return Caps{CanInstall: true} }

// Install runs the install step under sudo (the same argv offerInstall builds).
func (t NodeTarget) Install(path string, replace bool) error {
	if t.RunSudo == nil || t.Self == "" {
		return errors.New("the node target has no way to run sudo")
	}
	argv := []string{"sudo", "--", t.Self, "install", path}
	if replace {
		argv = append(argv, "--replace")
	}
	return t.RunSudo(argv)
}

// DeviceTarget is a node read through its probe login: facts only, it writes nothing (R-WEB-58).
type DeviceTarget struct {
	Probe *SSHProbe
	Conn  Conn
}

// Name is the target's name.
func (DeviceTarget) Name() string { return "device" }

// Can only probes.
func (DeviceTarget) Can() Caps { return Caps{CanProbe: true} }

// Facts reads the node's probe object.
func (t DeviceTarget) Facts(ctx context.Context) (probe.Result, error) {
	if t.Probe == nil {
		return probe.Result{}, errors.New("no probe configured")
	}
	return t.Probe.Probe(ctx, t.Conn)
}

// PlanNode is one node file of a plan: the shape of tfplan.Node, which webbs cannot import (tfplan's own test imports webbs: an import cycle).
type PlanNode struct {
	Name string
	Doc  []byte
}

// TerraformTarget writes the plan directory (R-WEB-62). Write is the adapter to tfplan.Write, wired by the program (cmd/dmzd-webbs); the page wiring
// is elsewhere.
type TerraformTarget struct {
	Dir   string
	Write func(dir string, nodes []PlanNode) error
}

// Name is the target's name.
func (TerraformTarget) Name() string { return "terraform" }

// Can writes a plan.
func (TerraformTarget) Can() Caps { return Caps{CanWritePlan: true} }

// WritePlan writes the plan for one node file, or two for a pair.
func (t TerraformTarget) WritePlan(nodes []PlanNode) error {
	if t.Dir == "" || t.Write == nil {
		return errors.New("the Terraform target has no plan folder or writer")
	}
	return t.Write(t.Dir, nodes)
}

// Pinger is the ping check (the draft requirement R-WEB-5x on refusals) from the device's side.
type Pinger interface {
	Ping(ctx context.Context, addr string) (answered bool, note string)
}

// DevicePinger is the stated gap of R-WEB-58: the probe login is read only and runs one fixed command, so it cannot ping.
type DevicePinger struct{}

// Ping never pings; it says what is needed.
func (DevicePinger) Ping(_ context.Context, addr string) (bool, string) {
	return false, fmt.Sprintf("not checked: a ping of %s needs the node target (the probe login cannot ping)", addr)
}

// TargetCan is what the session's targets can do together; the page offers only that.
func (s *Server) TargetCan() Caps {
	var c Caps
	for _, t := range s.targets() {
		c = c.Union(t.Can())
	}
	return c
}

func (s *Server) targets() []FlowTarget {
	if len(s.opt.Targets) > 0 {
		return s.opt.Targets
	}
	if s.opt.Workstation {
		return []FlowTarget{DeviceTarget{}, TerraformTarget{}}
	}
	return []FlowTarget{NodeTarget{}}
}
