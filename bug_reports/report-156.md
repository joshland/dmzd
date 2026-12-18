# report-156: `sysctl.dangerous` accepts kernel settings that run programs

**Status:** fixed in 2.5.8
**Found:** 2026-12-17, internal security review of 2.5.7
**Area:** validate, api
**Requirements:** new R-SEC-60, R-SEC-39
**Severity:** high: the apply role could reach root

## What happens

`sysctl.dangerous` takes any kernel setting and any value, and the apply role may change it.

## Expected

The section overrides tuning, never makes the kernel run something, and needs admin.

## Fix and test

The settings that make the kernel run a program or write a file are refused, keys and text values have a class, and the section is protected. TestDangerous_RSEC60_NoProgramAndPlainValues, TestProtectedChanges_RSEC39. Decision: [Q-SEC-10](../docs/decision/Q-SEC-10.md).
