-- dmzd from /etc/dmz/gateway.yml - do not edit.
-- Read by dnsdist's dmzReload(); a change here is applied without a restart.
return {
  zones = {
    {
      ["log"] = true,
      ["name"] = "office",
      ["nets"] = {"10.20.0.0/24"},
      ["policy"] = "full",
    },
    {
      ["log"] = false,
      ["name"] = "guest",
      ["nets"] = {"10.30.0.0/24"},
      ["policy"] = "local",
    },
  },
  hosts = {
    ["fw-a.office.example.net."] = {
      ["a"] = {"10.20.0.1"},
      ["aaaa"] = {},
      ["only"] = {},
    },
    ["intranet.example.net."] = {
      ["a"] = {"10.20.0.8", "10.20.0.9"},
      ["aaaa"] = {},
      ["only"] = {"office"},
    },
    ["nas.office.example.net."] = {
      ["a"] = {"10.20.0.5"},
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
    ["5.0.20.10.in-addr.arpa."] = "nas.office.example.net.",
  },
  routes = {
    {
      ["action"] = "nxdomain",
      ["only"] = {},
      ["zone"] = "ads.example.com.",
    },
    {
      ["forward"] = {"10.20.0.2", "10.20.0.3"},
      ["on_failure"] = "servfail",
      ["only"] = {},
      ["zone"] = "ad.example.net.",
    },
    {
      ["forward"] = {"10.20.0.9"},
      ["on_failure"] = "servfail",
      ["only"] = {"office"},
      ["zone"] = "example.org.",
    },
  },
  lease_domains = {
    {
      ["domain"] = "office.example.net.",
      ["zone"] = "office",
    },
  },
}
