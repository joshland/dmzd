-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "lan0",
      ["nets"] = {"192.168.88.0/24"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["client1.iso2.test."] = {
      ["a"] = {"192.168.88.50"},
      ["aaaa"] = {},
      ["only"] = {},
    },
    ["rig-hostc.iso2.test."] = {
      ["a"] = {"192.168.88.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.88.168.192.in-addr.arpa."] = "rig-hostc.iso2.test.",
    ["50.88.168.192.in-addr.arpa."] = "client1.iso2.test.",
  },
  routes = {},
  lease_domains = {},
}
