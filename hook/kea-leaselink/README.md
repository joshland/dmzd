# kea-leaselink

The Kea `run_script` hook of dmzd (Q-DNS-10, R-DNSN-13). Kea starts it once per lease event (`kea-leaselink <hook point>`, the lease in `KEA_LEASE4_*`, the batch in
`KEA_LEASES4_AT<i>_*`); it sends the events as one request line to the names daemon's unix socket (`$DMZ_ROOT/run/dmz/dnsnames.sock`, contracts
[names-socket](../../docs/contracts/names-socket.md) and [lease-event](../../docs/contracts/lease-event.md)) and exits. 2 s deadline for the whole call; exit 0 sent, 1 failure, 2 usage.
It starts in about a millisecond, which is the point: the Go child it replaces paid a Go runtime start per lease. Kea's rendered hook entry points straight at the installed binary
(`/usr/share/kea/scripts/kea-leaselink`), with no shell in between.

    make hook            # zig build -Doptimize=ReleaseSafe -> bin/kea-leaselink
    cd hook/kea-leaselink && zig build test

Zig 0.17 (docs/DEPS.md). No external Zig packages; libc only. Tests: the unit tests in `src/main.zig` and `src/common.zig` (`zig build test`), and the differential test
`internal/dnsnames/hookzig_test.go` that feeds the same environment to this binary and to the Go `HookEvents` (`dmzd dns-hook`, kept as the oracle and a diagnostic command).

## Origin and licence

Vendored from the owner's leaselinkd repository, local checkout `~/src/leaselinkd`, branch `dmz-leased`, commit `37cd339`:
`src/kea_hook/main.zig`, `src/common.zig`, `src/c/kea_hook.h`, `build.zig`.

Kept: the poll-based socket code (non-blocking connect, send and receive under one monotonic deadline), the log levels, `--loglevel`, `--help`, JSON escaping.

Changed or dropped:

- The OPNsense product variant (`is_dmz` branches, `hook_options`, `kea-leaselink` for leaselinkd and `kea-leaselink-dmz`) is gone: this is the dmz product only.
- The HTTP-over-socket `POST /lease_event` and the `lease` JSON of leaselinkd's `dmz-leased` are replaced by dmzd's line protocol (`{"cmd":"event","events":[...]}`) and event JSON.
- The `hook.json` configuration file, `tcp://` transport and the `timeout_seconds` setting are dropped (the socket is fixed by the contract, the deadline is 2 s).
- The hostname and address validation (`acceptLease`) is dropped: the Go child forwards everything raw and the daemon decides, so the two behave the same.
- The batch cap of 256 is raised to the contract's 4096 and the batch goes in one request (as `SendHook` does), not one request per lease.
- The default log level is WARN (Kea runs it per event).
- The leaselinkd integration tests (`tests/dmz_integration.sh`, the mock Kea and dnsdist scripts) exercise the `dmz-leased` daemon, which dmzd does not use, and were not ported; the hook
  tests of `main.zig` were replaced by the unit tests here.

Licence: the leaselinkd checkout has no LICENSE file and no SPDX headers; its `PKGBUILD` declares `license=('MIT')`. The code is the owner's own. The files here carry
`SPDX-License-Identifier: GPL-2.0-only` like the rest of this repository; MIT-licensed code is compatible with that, but the owner should confirm that the relicensing of this
subset is intended (it does not change leaselinkd).
