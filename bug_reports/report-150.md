# report-150: secret placeholders are filled in in every rendered file

**Status:** fixed in 2.5.7
**Found:** 2026-12-17, internal security audit of 2.5.6
**Area:** apply
**Requirements:** R-IPSEC-11; new R-SEC-58
**Severity:** high: a secret could be copied into a file other local users can read

## What happens

The apply replaces the placeholders of secrets in the content of every file of the plan, not only in the files that are made to hold one.

## Expected

A secret is in its own closed file only.

## Fix and test

The renderer marks those files; the apply fills placeholders in only there and refuses a marked file others can read, and a document holds no placeholder (R-SEC-56). TestSEC_RSEC58_PlaceholdersOnlyInMarkedFiles. Decision: [Q-SEC-9](../docs/decision/Q-SEC-9.md).
