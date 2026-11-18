# Known configuration defects

A **configuration defect** is something wrong with the machine's own setup (not with dmzd) that stops a dmzd feature from working. dmzd names each one with a tag, `CD-<n>`, so that the console, the page, `dmzctl doctor` and this folder all say the same thing, and so that the same problem is recognised the next time it appears.

Rules:

- A tag is never reused or renumbered. A defect that no longer exists stays in the table, marked retired.
- Every tag that code prints has a row here and, when there is something to understand, a write-up `CD-<n>.md` ("for the curious": what it is, what it means, how to see it, how to fix it for now and for good). A test (`TestConfigDefects_AreDocumented`) fails when a tag in the code has no row.
- A defect that dmzd itself causes is not a configuration defect: it is a bug report (`bug_reports/`).
- The fix commands a program offers are fixed, listed in the code and checked against an allow-list before anything is run (`dmzd-webbs --fix`).

| Tag | What | Shown by | Write-up |
|---|---|---|---|
| CD-1 | IPv6 address generation is off on an interface (`addr_gen_mode` 1, or `LinkLocalAddressing=no`): no link-local address, so no link-local pairing or heartbeat | `dmzd-webbs` | [CD-1](CD-1.md) |
| CD-2 | IPv6 is disabled on the interface (`disable_ipv6=1`, on it or on `all`) | `dmzd-webbs` | row only: set `net.ipv6.conf.<if>.disable_ipv6=0` |
| CD-3 | The interface is administratively down | `dmzd-webbs` | row only: `ip link set <if> up` |
| CD-4 | The interface has no link (no carrier: cable, switch port, virtual NIC not connected) | `dmzd-webbs` | row only: nothing to run; look at the cable or the hypervisor |
