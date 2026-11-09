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
  hosts = {},
  ptr = {},
  routes = {},
  lease_domains = {},
}
