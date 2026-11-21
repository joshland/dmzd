# report-04: the peer's lease env is sourced as root shell on the active node

- **Status:** fixed in dmzd 1.32.1 (rig proof: run 197, phases W L N on a shared-WAN pair, 2026-11-10)
- **Found:** 2026-11-09, security review ([review/RECOMMENDATIONS-2026-11-09.md](../docs/old-docs/review/RECOMMENDATIONS-2026-11-09.md) S-1)
- **Area:** shared-WAN HA guard (`internal/ha`), rendered `wan.sh`
- **Requirements:** R-SW-41 (new); contract ha-guard 3.1 (`GET /lease`) and 3.5
- **Severity:** high: anyone holding the guard sync key, or a compromised peer guard, gets root on the other node at its next pivot

## What happens

`PullLease` (`internal/ha/guard.go`) writes the `env` field of the peer's `/lease` answer verbatim to `/var/lib/dmz/wan-lease.env`. The rendered `wan.sh`
does `. $ENVF` on the node that becomes MASTER, as root. Any shell text in the file runs, for example a value `$(...)` or a line of its own.
The copied dhcpcd lease blob was written without a size or content check either.

## Expected

The env is data. The guard parses it into a typed record (IPv4 address, prefix 0..32, IPv4 router and server, non-negative integers) and refuses
the whole lease on any other key, a duplicate or a bad value; the file is written from the record. `wan.sh` reads keys without sourcing and checks
the shape again. The lease blob has a size cap and must look like a DHCP message.

## Reproduction

Serve `{"lease_b64": <any>, "env": "LEASE_IP=$(id)\n"}` from a peer with the sync key; the standby writes the file and `wan.sh MASTER` executes it.
Unit level: `TestGuard_RSW41_AHostileLeaseWritesNothing`.

## Where in the code

`internal/ha/guard.go` PullLease; `internal/render/sharedwan_tmpl.go` (`. $ENVF`, and `wan-check.sh`'s read of `LEASE_ROUTER`).

## Fix and test

`internal/ha/leaseenv.go` (`ParseLeaseEnv`, `LeaseEnv.Text`, `CheckLeaseBlob`); `wan.sh` `lease_get` plus `case` checks; `wan-check.sh` checks the router.
Tests: `TestParseLeaseEnv_RSW41`, `TestCheckLeaseBlob_RSW41`, `TestGuard_RSW41_*`, goldens `gateway-ha-shared-wan*`. Rig: a pair with a real lease
copy (the blob check assumes dhcpcd stores the raw DHCP message) and a pivot.

## Related decisions

None needed; the golden change is a security fix with no change of behaviour (DEVIATIONS row, report-04).
