// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// ProbeResult is the JSON object `dmzctl host probe` prints (contract bootstrap-handoff section 3, R-WEB-58). V is 1.
type ProbeResult struct {
	V   int `json:"v"`
	CPU struct {
		Model string `json:"model"`
		Count int    `json:"count"`
	} `json:"cpu"`
	MemMB    int            `json:"mem_mb"`
	Storage  []ProbeStorage `json:"storage"`
	NICs     []ProbeNIC     `json:"nics"`
	Kernel   string         `json:"kernel"`
	Dmzd     string         `json:"dmzd"`
	Accounts struct {
		Installer bool `json:"installer"`
		Probe     bool `json:"probe"`
	} `json:"accounts"`
}

// ProbeStorage is one disk.
type ProbeStorage struct {
	Dev    string  `json:"dev"`
	SizeGB float64 `json:"size_gb"`
	FreeGB float64 `json:"free_gb"`
}

// ProbeNIC is one network interface.
type ProbeNIC struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Link      bool     `json:"link"`
	SpeedMbps int      `json:"speed_mbps"`
	Driver    string   `json:"driver"`
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
}

// runProbe is the forced command of the `probe` login (R-SEC-44, R-WEB-58). It is read only, takes no argument (SSH_ORIGINAL_COMMAND and the arguments are
// ignored) and prints the one JSON object and nothing else.
func runProbe(c *cli.Ctx, _ *cli.Args) int {
	r := CollectProbe(c)
	b, err := json.Marshal(r)
	if err != nil {
		return c.Fail(err)
	}
	c.Println(string(b))
	return 0
}

// CollectProbe reads the facts. A fact that cannot be read is left empty or zero: the probe never fails halfway.
func CollectProbe(c *cli.Ctx) ProbeResult {
	var r ProbeResult
	r.V = 1
	r.Storage, r.NICs = []ProbeStorage{}, []ProbeNIC{}
	if b, err := os.ReadFile(c.RP("/proc/cpuinfo")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(ln, ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "model name":
				if r.CPU.Model == "" {
					r.CPU.Model = strings.TrimSpace(v)
				}
			case "processor":
				r.CPU.Count++
			}
		}
	}
	if b, err := os.ReadFile(c.RP("/proc/meminfo")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if f := strings.Fields(ln); len(f) >= 2 && f[0] == "MemTotal:" {
				kb, _ := strconv.Atoi(f[1])
				r.MemMB = kb / 1024
			}
		}
	}
	r.Storage = probeStorage(c)
	r.NICs = probeNICs(c)
	r.Kernel = strings.TrimSpace(c.ExecRaw(5*time.Second, applyCmd("uname", "-r")).Stdout)
	r.Dmzd = version.Version
	r.Accounts.Installer = installer.AccountExists(c.Root(), installer.InstallerUser)
	r.Accounts.Probe = installer.AccountExists(c.Root(), installer.ProbeUser)
	return r
}

type lsblkNode struct {
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	Size       json.Number `json:"size"`
	Mountpoint string      `json:"mountpoint"`
	Children   []lsblkNode `json:"children"`
}

func probeStorage(c *cli.Ctx) []ProbeStorage {
	out := []ProbeStorage{}
	res := c.ExecRaw(10*time.Second, applyCmd("lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,MOUNTPOINT"))
	var doc struct {
		Blockdevices []lsblkNode `json:"blockdevices"`
	}
	if res.Err != nil || json.Unmarshal([]byte(res.Stdout), &doc) != nil {
		return out
	}
	const gb = 1e9
	for _, d := range doc.Blockdevices {
		if d.Type != "disk" {
			continue
		}
		size, _ := d.Size.Float64()
		s := ProbeStorage{Dev: "/dev/" + d.Name, SizeGB: round1(size / gb)}
		// free space: the sum of df over the mounted filesystems that sit on this disk
		var free float64
		var walk func(n lsblkNode)
		walk = func(n lsblkNode) {
			if n.Mountpoint != "" && !strings.HasPrefix(n.Mountpoint, "[") {
				df := c.ExecRaw(5*time.Second, applyCmd("df", "-B1", "--output=avail", n.Mountpoint))
				if f := strings.Fields(df.Stdout); df.Err == nil && len(f) >= 2 {
					v, _ := strconv.ParseFloat(f[1], 64)
					free += v
				}
			}
			for _, ch := range n.Children {
				walk(ch)
			}
		}
		walk(d)
		s.FreeGB = round1(free / gb)
		out = append(out, s)
	}
	return out
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func probeNICs(c *cli.Ctx) []ProbeNIC {
	out := []ProbeNIC{}
	res := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "addr", "show"))
	var links []struct {
		Ifname   string `json:"ifname"`
		LinkType string `json:"link_type"`
		Address  string `json:"address"`
		AddrInfo []struct {
			Family    string `json:"family"`
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if res.Err != nil || json.Unmarshal([]byte(res.Stdout), &links) != nil {
		return out
	}
	for _, l := range links {
		if l.Ifname == "lo" || l.LinkType == "loopback" {
			continue
		}
		n := ProbeNIC{Name: l.Ifname, MAC: l.Address, IPv4: []string{}, IPv6: []string{}}
		// the permanent MAC where the kernel keeps it (ethtool -P); the current one otherwise
		if p := permMAC(c, l.Ifname); p != "" {
			n.MAC = p
		}
		for _, a := range l.AddrInfo {
			cidr := a.Local + "/" + strconv.Itoa(a.Prefixlen)
			if a.Family == "inet" {
				n.IPv4 = append(n.IPv4, cidr)
			} else if a.Family == "inet6" {
				n.IPv6 = append(n.IPv6, cidr)
			}
		}
		base := "/sys/class/net/" + l.Ifname + "/"
		if b, err := os.ReadFile(c.RP(filepath.Join(base, "carrier"))); err == nil {
			n.Link = strings.TrimSpace(string(b)) == "1"
		}
		if b, err := os.ReadFile(c.RP(filepath.Join(base, "speed"))); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v > 0 {
				n.SpeedMbps = v
			}
		}
		n.Driver = ethtoolDriver(c, l.Ifname)
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func permMAC(c *cli.Ctx, ifname string) string {
	r := c.ExecRaw(5*time.Second, applyCmd("ethtool", "-P", ifname))
	if r.Err != nil {
		return ""
	}
	if _, v, ok := strings.Cut(r.Stdout, "Permanent address:"); ok {
		return strings.ToLower(strings.TrimSpace(v))
	}
	return ""
}

func ethtoolDriver(c *cli.Ctx, ifname string) string {
	r := c.ExecRaw(5*time.Second, applyCmd("ethtool", "-i", ifname))
	if r.Err != nil {
		return ""
	}
	for _, ln := range strings.Split(r.Stdout, "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.TrimSpace(k) == "driver" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
