---
id: Q-SEC-8
title: "May the provisioning webbs token write secrets on the device (PUT /v1/secrets), so the page takes them as Q-WEB-12 says?"
status: decided
raised: 2026-12-06
decided: 2026-12-06
decider: owner
blocks: [R-WEB-71]
spec: [docs/spec/security.md R-SEC-48, docs/spec/webbs.md R-WEB-71, docs/spec/api.md]
related: [Q-WEB-12, Q-WEB-11, Q-SEC-4]
superseded_by:
kind:
---

# Q-SEC-8: May the provisioning webbs token write secrets on the device?

Decision: A: the provisioning token may write a referenced secret, on the provisioning listener only, while the window is open.

## Question

Q-WEB-12 point 2 says webbs on the firewall "takes and applies" the secrets. Since 2.1.34 the page can apply and confirm through the daemon's
provisioning listener with its own token (R-SEC-48, R-WEB-73), but that token has the **apply** scope, and a secret write (`PUT /v1/secrets/{key}`,
Q-SEC-4) needs **admin**. So today the device's review shows each secret as set / not set and the console offers `sudo dmzctl secret set PATH` for each
(R-WEB-71, built with that gap); the page itself takes no value.

## Options

- **A. The provisioning token may write secrets, nothing else of admin.** On the provisioning listener only (127.0.0.1, while the window is open), the
  webbs token is admitted to `PUT /v1/secrets/{key}` for a key the configuration references. The value goes from the browser over the webbs TLS
  session to the daemon and into the 0600 file; it is never shown again (write-only, as today). Cost: anyone holding the webbs login code during the
  window can set a secret; they can already apply a configuration.
- **B. Keep it at the console.** The page lists the secrets and the console sets them (today's behaviour). Cost: a second place for the admin during
  first setup.
- **C. An admin-scope provisioning token.** Simplest code; the token can also manage tokens and the rest of admin, which the window does not need.

## Recommendation

A: it gives the device flow Q-WEB-12 asked for, with the narrowest widening (one path, one listener, one window, keys the configuration names).

## Decision

Owner (2026-12-06), verbatim: "q-web-12: option a"

Given as Q-WEB-12, which had no open options; read as this record (the secret write Q-WEB-12 point 2 needs), the only open question with option A
tied to Q-WEB-12. Option A: on the provisioning listener only, while the window is open, the webbs token may `PUT /v1/secrets/{key}` for a key the
configuration references; nothing else of admin.

## Actions

- [x] Spec: R-SEC-48 (what the token may do), R-WEB-71 (the page's secret form on the device), the secret-write contract (2.1.44).
- [x] Build and test: TestSecretPut_QSEC8_ProvisioningApplyTokenWrites, TestProvisionSecret_QSEC8_DeviceSetsASecretThroughTheListener (2.1.44).
- [ ] Rig: P1.RSEC48 sets one secret through the listener.
