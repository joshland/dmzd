-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "office",
      ["nets"] = {"10.20.0.0/24"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["fw-a.office.example.net."] = {
      ["a"] = {"10.20.0.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
    ["printer.office.example.net."] = {
      ["a"] = {"10.20.0.20"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.0.20.10.in-addr.arpa."] = "fw-a.office.example.net.",
    ["20.0.20.10.in-addr.arpa."] = "printer.office.example.net.",
  },
  routes = {},
  lease_domains = {},
}
