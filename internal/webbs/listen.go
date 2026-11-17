// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Choice is one place the server can listen on, as the console menu offers it.
type Choice struct {
	Label string // what the menu says
	Addr  string // host:port
	// Network is true for any choice but loopback: the admin chose a network address (R-WEB-14).
	Network bool
	// Ifaces are the interfaces pairing searches and listens on for this choice (R-WEB-21): the NIC of an interface choice, every NIC of
	// "all interfaces", none for loopback (a pair needs a network to find each other on).
	Ifaces []string
}

// ListChoices builds the menu: loopback first (the default), then all interfaces, then each IPv4 address of each NIC. ipv4 gives the
// addresses of one interface (the console reads them from the kernel; a test passes its own).
func ListChoices(port string, nics []NIC, ipv4 func(name string) []string) []Choice {
	out := []Choice{
		{Label: "loopback only (127.0.0.1): reach it with an SSH port forward (recommended)", Addr: "127.0.0.1:" + port},
		{Label: "all interfaces (0.0.0.0): every address of this box, the WAN too if it has one", Addr: "0.0.0.0:" + port, Network: true},
	}
	for _, n := range nics {
		out[1].Ifaces = append(out[1].Ifaces, n.Name)
	}
	for _, n := range nics {
		link := "no link"
		if n.Carrier {
			link = "link up"
		}
		for _, a := range ipv4(n.Name) {
			out = append(out, Choice{Label: fmt.Sprintf("%s (%s, %s): %s", n.Name, n.MAC, link, a), Addr: net.JoinHostPort(a, port), Network: true, Ifaces: []string{n.Name}})
		}
	}
	return out
}

// Choose asks the console which of the choices to use. An empty answer takes the first (loopback).
func Choose(in *bufio.Reader, out io.Writer, choices []Choice) (Choice, error) {
	fmt.Fprintln(out, "Where should dmzd-webbs listen?")
	for i, c := range choices {
		fmt.Fprintf(out, "  %d. %s\n", i+1, c.Label)
	}
	fmt.Fprintf(out, "Choice [1]: ")
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Choice{}, err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return choices[0], nil
	}
	n, err := strconv.Atoi(line)
	if err != nil || n < 1 || n > len(choices) {
		return Choice{}, fmt.Errorf("not a choice: %q", line)
	}
	return choices[n-1], nil
}

// IPv4Addrs reads the IPv4 addresses of one interface from the kernel.
func IPv4Addrs(name string) []string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			out = append(out, ipn.IP.String())
		}
	}
	return out
}
