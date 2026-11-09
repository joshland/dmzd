-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = true,
      ["name"] = "lan0",
      ["nets"] = {"10.10.0.0/24", "10.10.1.0/24"},
      ["policy"] = "full",
    },
    {
      ["log"] = false,
      ["name"] = "wgr0",
      ["nets"] = {"10.99.0.0/24"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["fw-a.lan.example.net."] = {
      ["a"] = {"10.10.0.254"},
      ["aaaa"] = {},
      ["only"] = {},
    },
    ["printer.lan.example.net."] = {
      ["a"] = {"10.10.0.20"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["20.0.10.10.in-addr.arpa."] = "printer.lan.example.net.",
    ["254.0.10.10.in-addr.arpa."] = "fw-a.lan.example.net.",
  },
  routes = {},
  lease_domains = {},
}
