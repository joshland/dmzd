# report-151: the apply role can change where a stored credential is sent

**Status:** fixed in 2.5.7
**Found:** 2026-12-17, internal security audit of 2.5.6
**Area:** API scopes
**Requirements:** R-SEC-39
**Severity:** medium: a credential the role may not read could be sent elsewhere

## What happens

The `*_file` keys and the tunnel broker's URL need the admin scope; the provider and options of a dynamic DNS name and the URL of the Loki server did not.

## Expected

Who may not read a credential may not redirect it either.

## Fix and test

They are protected keys. TestProtectedChanges_RSEC39. Decision: [Q-SEC-9](../docs/decision/Q-SEC-9.md).
