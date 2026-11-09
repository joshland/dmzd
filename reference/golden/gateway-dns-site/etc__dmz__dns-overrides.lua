-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "v20",
      ["nets"] = {"10.20.0.0/24", "10.21.0.0/24", "2001:db8:20::/64"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["fw-a.branch.example.net."] = {
      ["a"] = {"10.20.0.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.0.20.10.in-addr.arpa."] = "fw-a.branch.example.net.",
  },
  routes = {
    {
      ["forward"] = {"192.168.60.53", "192.168.60.54"},
      ["on_failure"] = "servfail",
      ["only"] = {},
      ["source"] = "10.21.0.1",
      ["via"] = "hqwg",
      ["zone"] = "corp.example.net.",
    },
    {
      ["forward"] = {"192.168.60.53"},
      ["on_failure"] = "recurse",
      ["only"] = {},
      ["source"] = "10.20.0.1",
      ["via"] = "hqwg",
      ["zone"] = "60.168.192.in-addr.arpa.",
    },
    {
      ["action"] = "address",
      ["address"] = "10.20.0.30",
      ["only"] = {},
      ["zone"] = "printers.example.net.",
    },
  },
  lease_domains = {},
}
