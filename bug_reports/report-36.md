# report-36: takeover fails at "failed to validate /etc/dmz/nftables.hold: netlink: Error: cache initialization failed: Invalid argument"

- **Status:** preflight added (R-CLI-52 F6); root cause on dmzd-0 not yet known
- **Found:** 2026-11-20, owner field test on dmzd-0 (1.40.57, after the report-35 fix): the failure path worked (named step, rollback, timer cancelled).
- **Area:** internal/ctl/host (preflight); internal/apply (nft -c of the hold file)

## Evidence
`sudo dmzctl host takeover` installed the nftables drop-in, then `nft -c` on /etc/dmz/nftables.hold failed with a kernel-side error ("cache initialization failed" is nft listing the existing ruleset, before it reads the file). Candidates: the running kernel has no matching nf_tables modules (kernel updated, no reboot), nft userspace newer than the kernel, or an existing table (a Kubernetes proxy or CNI on this node) that this nft cannot read.

## Change
`host check` and the takeover preflight run `nft list tables`; failure is FIX "nftables kernel" with the first line of the error and the reboot/modprobe hint; "Operation not permitted" is info (run with sudo). Tests: TestCheck_RCLI52_RequiredAndIgnored rows, TestTakeover_RCLI52_RefusesWhenNftablesKernelBroken.

## To find the cause on the node
`uname -r; ls /lib/modules; lsmod | grep nf_tables; sudo nft --version; sudo nft list tables; sudo nft -c -f /etc/dmz/nftables.hold`
