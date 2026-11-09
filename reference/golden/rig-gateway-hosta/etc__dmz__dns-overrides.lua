-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = false,
      ["name"] = "lan0",
      ["nets"] = {"192.168.17.0/24"},
      ["policy"] = "full",
    },
  },
  hosts = {
    ["client1.iso1.test."] = {
      ["a"] = {"192.168.17.50"},
      ["aaaa"] = {},
      ["only"] = {},
    },
    ["rig-hosta.iso1.test."] = {
      ["a"] = {"192.168.17.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
  },
  ptr = {
    ["1.17.168.192.in-addr.arpa."] = "rig-hosta.iso1.test.",
    ["50.17.168.192.in-addr.arpa."] = "client1.iso1.test.",
  },
  routes = {},
  lease_domains = {},
}
