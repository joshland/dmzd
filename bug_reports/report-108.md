# report-108: an apply through the daemon cannot validate dnsdist.conf (LuaJIT under MemoryDenyWriteExecute)

- **Status:** fixed in 2.1.47 (confirmed on the field unit 2026-12-06, after a daemon-reload and dmzd restart; report-110)
- **Found:** 2026-12-06, a field unit (shared-WAN standby) on 2.1.46, `sudo dmzctl apply`
- **Area:** packaging/arch/dmzd.service (also installed by the rpm)
- **Requirements:** R-SEC-25 (unit confinement), R-FW-3 (a validated file is checked before it replaces the live one), R-DNS-11 (dmzReload)
- **Severity:** high: every apply through the daemon that changes dnsdist.conf fails; nothing is installed, the box keeps running the old configuration

## What happens

    dmzctl: failed to validate /etc/dnsdist.conf: dnsdist: ../dnsdist-2.1.4/ext/luawrapper/include/LuaContext.hpp:130: auto LuaContext::LuaContext(bool)::(lambda)::operator()(lua_State *) const: Assertion `false && "lua_atpanic triggered"' failed.

A plain `dmzctl apply` on a box where dmzd runs is carried out by the daemon (R-APPLY-49), so the validator `dnsdist --check-config` runs inside
dmzd.service. Since 2026-11-12 (S-9) that unit sets `MemoryDenyWriteExecute=yes`. Arch's dnsdist 2.1.4 is built on LuaJIT, which needs memory that is
writable and executable; under the ban it aborts.

Narrowed on the unit, all with the same file (`/tmp/d1.conf`):

| How the check ran | Result |
|---|---|
| `dnsdist --check-config` from a root shell | Configuration OK |
| from a root shell with the open-file limit raised to the hard limit | Configuration OK |
| `systemd-run` with every dmzd.service sandbox setting | lua_atpanic |
| the same without `MemoryDenyWriteExecute` | Configuration OK |

The same ban also hits the console client dmzd runs for a DNS data change (`dnsdist -c -e "dmzReload()"`): it fails and the handler falls back to a
restart of dnsdist, so a data change cost a DNS restart instead of a reload.

## Why the rigs did not catch it

The rig suites of rig-1 and rig-2 set `DMZ_APPLY_VARS`, so their applies run in dmzctl's own process (tests/rig/suite_t.py notes this) and never
inside dmzd.service. The field units apply through the daemon. 2.1.41 changed dnsdist.conf (Q-DNS-3), which made the field unit validate it in the
daemon for the first time since the setting came in.

## Fix and test

- dmzd.service no longer sets `MemoryDenyWriteExecute`; the guard unit keeps it (it runs no dnsdist). R-SEC-25 says so.
- `TestUnit_RSEC25_DmzdAllowsLuaJIT` (packaging/unit_test.go) fails on the old unit.
- Open: a rig or bed check that applies a dnsdist.conf change through the daemon, so the daemon's sandbox is in the test path.
