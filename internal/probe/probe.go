// SPDX-License-Identifier: GPL-2.0-only

// Package probe holds the JSON object of the node probe (contract bootstrap-handoff section 3, R-WEB-58), shared by the box side
// (`dmzctl host probe`) and the workstation side (dmzd-webbs).
package probe

// Version is the major version of the object; a reader refuses another one.
const Version = 1

// Result is the object `dmzctl host probe` prints. V is Version.
type Result struct {
	V   int `json:"v"`
	CPU struct {
		Model string `json:"model"`
		Count int    `json:"count"`
	} `json:"cpu"`
	MemMB    int       `json:"mem_mb"`
	Storage  []Storage `json:"storage"`
	NICs     []NIC     `json:"nics"`
	Kernel   string    `json:"kernel"`
	Dmzd     string    `json:"dmzd"`
	Accounts struct {
		Installer bool `json:"installer"`
		Probe     bool `json:"probe"`
	} `json:"accounts"`
}

// Storage is one disk.
type Storage struct {
	Dev    string  `json:"dev"`
	SizeGB float64 `json:"size_gb"`
	FreeGB float64 `json:"free_gb"`
}

// NIC is one network interface.
type NIC struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Link      bool     `json:"link"`
	SpeedMbps int      `json:"speed_mbps"`
	Driver    string   `json:"driver"`
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
}
