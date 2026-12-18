# report-155: smaller items of the review of 2.5.7

**Status:** fixed in 2.5.8
**Found:** 2026-12-17, internal security review of 2.5.7
**Area:** validate, api
**Requirements:** R-SEC-39, R-SEC-57
**Severity:** low

## What happens

The Loki URL takes characters the log shipper expands; the IPsec `peer` and `remote_id` of a tunnel could be changed by the apply role; the injection test of 2.5.7 tries only fields that an example or snippet holds.

## Expected

No expansion in the URL; where a key is offered needs admin; every field is tried or listed with a reason.

## Fix and test

TestText_RSEC57_LokiURLExpandsNothing, TestProtectedChanges_RSEC39, TestText_RSEC57_EveryFieldIsTried (with a test document for the fields no example shows). Decision: [Q-SEC-10](../docs/decision/Q-SEC-10.md).
