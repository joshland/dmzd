# report-153: secret file contents reach the IPsec configuration as syntax

**Status:** fixed in 2.5.8
**Found:** 2026-12-17, internal security review of 2.5.7
**Area:** apply
**Requirements:** R-IPSEC-11; new R-SEC-59
**Severity:** high: the content of a pre-shared key file could change the IPsec configuration (from the secret-write scope)

## What happens

The apply puts the content of a pre-shared key file into swanctl.conf as it is. Characters that strongSwan reads as syntax change the configuration; a `#` cuts the key short.

## Expected

The key is one opaque value, whatever it holds.

## Fix and test

The key is written as strongSwan's `0s<base64>`; keys already in strongSwan's `0x`/`0s` form are kept; the apply warns where a key's meaning changes; the writers refuse `{ } # "` and control characters, and the VRRP password's syntax characters. TestSEC_RSEC59_PSKIsWrittenEncoded, TestRender_RSEC59_EveryPSKIsAKeyToken, TestPSK_RSEC59_ValueIsOneToken, TestCheckValue_RSEC59_WritersRefuseSyntax. Decision: [Q-SEC-10](../docs/decision/Q-SEC-10.md).
