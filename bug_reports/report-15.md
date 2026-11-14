# report-15: Kea refuses to load the lease hook from /usr/lib/dmz, so Kea does not start on a node with lease names

- **Status:** fixed in 1.37.2 (rig proof pending: phase K)
- **Found:** 2026-11-14, rig run 330 (phase K, hosta, build 026cd9a, the first run with the Zig hook of Q-DNS-10)
- **Area:** render, packaging, rig build
- **Requirements:** R-DNSN-13
- **Severity:** high: with `register_leases` Kea fails to load `libdhcp_run_script.so` and the start fails, so the node serves no DHCP.

## What happens

R-DNSN-13 installed the hook binary at `/usr/lib/dmz/kea-leaselink` and named that path in Kea's `run_script` entry. Kea's run_script library only accepts a script below its configured directory: `RUN_SCRIPT_LOAD_ERROR Run Script hooks library failed: invalid path specified: '/usr/lib/dmz', supported path is '/usr/share/kea/scripts'`. The hooks library fails to load, Kea exits.

## Expected

The hook binary is installed where Kea allows it, `/usr/share/kea/scripts/kea-leaselink`, and `run_script` names it directly (no wrapper script, no fallback; owner, 2026-11-14).

## Where in the code

`internal/paths/paths.go` (the path constant), `internal/render/leased.go` and `kea.go`, the doctor check `dns.hook`, `packaging/` (Arch, Debian, RPM), `tests/rig/dmzd_build.py` (install dir), `hook/kea-leaselink/README.md`, docs.

## Fix and test

Every occurrence of the path moves to `/usr/share/kea/scripts/kea-leaselink`; the rig build installs there. `TestHook_RDNSN13_KeaRunsTheBinaryDirectly` and the doctor test carry the new path. Unit tests could not see this: only Kea itself checks the directory. Rig proof: phase K (Kea starts with the hook; leases reach the names daemon).
