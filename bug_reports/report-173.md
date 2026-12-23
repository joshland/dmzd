# report-173: Two outbound NAT rules with the same source and the same address give a file that does not validate

**Status:** fixed in 2.5.21 (TestConvert_RMIG6_SourceNATListAndDuplicates)
**Found:** 2026-12-22, the same planning as report-172: the secondary's converted file has one validation error left after its NICs are bound
**Issue:** -
**Area:** the migrator (`internal/migrate/opnsense`, firewall.go `snatRules`)
**Requirements:** R-MIG-6, the validator's SNAT pin rule (`firewall.snat[i].from: <net> is already pinned`)
**Severity:** medium: the file does not validate until it is edited by hand, and the error does not say which export rule caused it

## What happens

The export has two outbound rules (on OPNsense, one rule per interface or per source group is common) whose sources both contain the same
network and whose translation address is the same WAN address. The migrator writes one `snat` entry per source of each rule, so the network
appears twice; the validator refuses the second (`firewall.snat[9].from: 10.x.0.0/16 is already pinned`).

## Expected

A second entry with the same source and the same `wan_ip` is the same translation: left out, with a mapped row that says it was merged. The
same source to a **different** address is a real conflict (the first rule wins on *Sense): left out, with a review row naming both rules.

## Fix and test

Dedupe in `snatRules` by (source, wan_ip) and report as above; a test that names R-MIG-6 with both cases, and the converted fixture validates.
