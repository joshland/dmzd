# report-174: migrate scrub left the owner's domain in place when it stood whole in a field the scrub does not know

**Status:** fixed in 2.5.22 (TestScrub_RMIG22_ADomainInAnUnknownFieldIsStillReplaced)
**Found:** 2026-12-22, in the field: two exports of an HA pair scrubbed for a migration question still held the owner's domain in about 90
places each (system domain, Kea's domain_name, domain_search, ddns_qualifying_suffix, host overrides)
**Issue:** -
**Area:** `internal/migrate/scrub` (pass 1, the vocabulary)
**Requirements:** R-MIG-22
**Severity:** high: the scrubbed copy is meant to be shared, and it named the owner

## What happens

Pass 1 collects as *vocabulary* every whole value of a field that is not a name, a list or free text, so that a host called `network` or `lan`
does not rename the configuration words. Kea's `ddns_qualifying_suffix` is such a field, and it holds the domain whole: the domain became a
word of the configuration and was registered as a name nowhere. The leak check looks for registered names, so it did not see it either.

## Fix

A whole value shaped like a domain of the owner's (dotted, not a public suffix, a documentation name, an address or a file name) is never
vocabulary. The test is a minimal export with the domain in the system section and in Kea's fields: no trace of it is left, and a real
configuration word (`network`) is kept.

## Note

Exports scrubbed before 2.5.22 should be scrubbed again before they are shared.
