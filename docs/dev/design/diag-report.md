# Diagnostic report: hardware and runtime detail, with an anonymize mode (plan, not built)

Owner, 2026-11-11: "We should make a diagnostic tool for collecting as much hardware detail as possible, and it should have a 'anonymize
report' mode to strip mac addresses, IP address, etc. we should gather interface counters and stats, memory stats, CPU timing history,
interrupt details, sysctls, etc."

`dmzctl diag [--anonymize] [--sample SECONDS] [--out FILE]`. It only reads. One item failing never stops the report; the manifest says
what ran, how long it took, and what failed or was missing (no root, tool absent).

## What it collects

| Group | Sources |
|---|---|
| System | kernel and command line, `uname`, DMI product and board (no serials when anonymized), `lscpu`, CPU flags, NUMA layout, dmzd version and packages |
| Memory | `/proc/meminfo`, `/proc/vmstat`, `/proc/buddyinfo`, `/proc/slabinfo` (root), `/proc/pressure/*`, hugepages, zram |
| CPU timing history | `/proc/stat` per CPU sampled every second for `--sample` seconds (user, system, irq, softirq, steal, iowait), `/proc/loadavg`, scheduler stats, frequency and governor, thermal zones |
| Interrupts | `/proc/interrupts` twice (rates), `/proc/softirqs` twice, per-IRQ `smp_affinity_list`, RPS and XPS masks per queue, irqbalance state |
| Network devices | `ip -s -s link`, `/sys/class/net/*/statistics`, `ethtool -i -k -g -l -c -S` per device, speed and duplex, queue counts, `/proc/net/softnet_stat` (drops, time squeezes), bonding and bridge state |
| PCI and modules | `lspci -nnvv`, loaded modules that matter (nic, nf_*, wireguard) |
| Kernel network state | conntrack count, max, buckets and `conntrack -S`, `ip rule`, `ip route`, `nft` counters, `sysctl -a` (net, vm, kernel, fs) |
| dmzd | version, `dmzctl status`, `doctor`, `ha status` (the readiness verdict), `ha history`, the last apply and its plan impact, the unit states, the last N journal lines of dmzd's units |

## Anonymize mode

The goal is a report an owner can post publicly and a developer can still debug from. So relationships survive and identities do not.

- **MAC addresses:** the vendor prefix (OUI) is kept by default, because the driver and quirks depend on it, and the rest is replaced by a keyed pseudonym; `--strict` hides the OUI too.
  The same MAC is the same pseudonym everywhere in the report. EUI-64 parts of IPv6 addresses (link-local, SLAAC) are mapped with their MAC.
- **IP addresses:** prefix-preserving keyed mapping: two addresses that shared a /24 still do, the subnet sizes in prefixes stay, so routing and
  NAT problems stay visible. Loopback, unspecified, multicast and the well-known special ranges stay as they are. Private ranges are mapped too
  (they show a site's plan); the mapped values are never real ones of the same range.
- **Names:** the hostname, domain, DNS names and DHCP client names become `host-1`, `name-2`, and so on; the machine-id, DMI UUID and serial numbers
  are dropped; SSIDs and user names likewise.
- **Secrets:** the redaction patterns of R-AI-2/3 (keys, tokens, PEM blocks, `password=`) always apply, with or without `--anonymize`.
- **Keyed per report:** the key is random per run and kept in memory. `--keep-map FILE` (mode 0600) writes the mapping so the owner can read the
  report back; without it nothing can reverse it.
- **Fail closed:** before writing, a leak scan checks the output for every identifier the collector saw as a raw value (each MAC, address, hostname, serial).
  If one is still there the report is not written and the error names the kind of value, not the value.

## Output

A single `.tar.gz` (or a directory): `manifest.json` (items, commands, durations, failures, whether anonymized and with which options), one file per item
in its original text form, and `report.json` with the numbers that can be diffed (counters, rates over the sample, interrupt distribution). Text first:
a person reads it with `less`.

## MCP

`dmz_diag` (read scope) returns the anonymized report, always anonymized, never the raw one. `dmz_signal_report` (odd-signals.md) attaches it.

## Order

1. The collector, with the manifest and the failure handling, no anonymization (root, on the rig first).
2. The anonymizer and the leak scan, with tests built from real-looking dumps; the rig's output is the corpus.
3. The sampled rates and `report.json`.
4. The MCP tool.

## Open points

- Whether the OUI default and mapping private ranges are what the owner wants for public posting.
- Size limits (slabinfo and journal tails can be large).
- Whether `diag` also runs short load probes (no: it reads; the performance phases P and Q measure).
