# report-149: free text of the configuration reaches other programs' files without a character class

**Status:** fixed in 2.5.7
**Found:** 2026-12-17, internal security audit of 2.5.6
**Area:** validation; rendering (IPsec, BIRD, networkd, the tunnel broker job)
**Requirements:** R-SEC-5; new R-SEC-56, R-SEC-57
**Severity:** critical: someone who may change the configuration but is not root could go beyond that role

## What happens

A few fields were checked only as "a non-empty string", or by their directory, and are written as they are into files that root programs read.

## Expected

What a role below root writes stays data.

## Fix and test

Every string that holds a control character is refused, and the fields that are written unquoted have a class. TestText_RSEC56_RSEC57_NothingInjects changes every string of every example and snippet. Decision: [Q-SEC-9](../docs/decision/Q-SEC-9.md).
