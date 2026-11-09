-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "lan0",
      ["nets"] = {"10.20.0.0/24", "2001:470:1f0f:abc::/64"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["fw-a.lan.example.net."] = {
      ["a"] = {"10.20.0.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.0.20.10.in-addr.arpa."] = "fw-a.lan.example.net.",
  },
  routes = {},
  lease_domains = {},
}
