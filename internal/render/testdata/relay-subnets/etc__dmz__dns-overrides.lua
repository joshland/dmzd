-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "office",
      ["nets"] = {"10.20.0.0/24", "10.200.1.0/24", "10.200.2.0/24", "10.201.0.0/22"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["fw-relay.office.example.net."] = {
      ["a"] = {"10.20.0.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.0.20.10.in-addr.arpa."] = "fw-relay.office.example.net.",
  },
  routes = {},
  lease_domains = {
    {
      ["domain"] = "office.example.net.",
      ["zone"] = "office",
    },
  },
}
