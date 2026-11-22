# Contract: the emergency API listener

**Status:** built, gap (2026-11-21; the gap named in R-CLI-58: the rule returns within 5 s of an apply). Component specs: [../spec/cli.md](../spec/cli.md) R-CLI-58, [../spec/api.md](../spec/api.md) R-API-13, [../spec/security.md](../spec/security.md) R-SEC-45, [../spec/doctor.md](../spec/doctor.md) R-DOC-7. Decision: [Q-CLI-15](../decision/Q-CLI-15.md).

## 1. Parties and direction

The **admin at the console** (root) starts it with `dmzctl emergency listen-on`; `dmzd` runs the listener and the firewall rule; a **remote client** (the admin's workstation, `dmzctl --host`, Terraform) uses it. The remote client talks to the listener; nothing else is opened.

## 2. Transport and authority

- TLS to the stated address and the API port, the certificate of R-API-3, bearer token of scope `apply` generated for this listener only (R-SEC-45), printed once on the console.
- Authority to start, change or stop it: root on the box. Authority to use it: the source network named with `--from` and the token.
- It admits only `--from`, only the API port, only on the stated interface. Wildcard addresses, names and the match-all networks are refused.

## 3. Messages

Command: `dmzctl emergency listen-on --iface IF --address ADDR --from CIDR [--for DURATION]`; `emergency off`; `emergency status` (address, interface, source network, time left, the token's age; never the token).

## 4. Semantics

- The address is added to the interface only when it is not there already, and removed at the end only when the listener added it.
- The firewall rule is one temporary rule, added with the listener and removed with it, **also after a restart of dmzd** (the state is kept and rechecked at start; an expired listener is removed at start, one with time left is re-established).
- A WAN-side interface or address is allowed only with `--from` and under a hard maximum lifetime (R-API-13); the default and the maximum are fixed in the spec when built.
- One listener at a time; a second `listen-on` is refused with the first one's state.
- It is allowed on a Terraform-managed box (R-CLI-57); it does not rewrite the managed document.

## 5. Failure behaviour

- The address cannot be added, the rule cannot be rendered or the listener cannot bind: nothing is left behind, the command says which step failed and exits non-zero.
- The clock ends while the admin works: the listener closes, in-flight requests finish within a short grace, the rest are refused; the admin starts it again.
- A crash of dmzd while open: at restart the state is read and the listener is either re-established for the time left or removed. Built: re-established when the expiry is in the future (same address, port, expiry and token, the rule once), removed with the reason logged otherwise (`TestRecover_RCLI58_ReestablishesForTheTimeLeft`, `TestRecover_RCLI58_RemovesAnExpiredOrphan`).
- Doctor raises a critical finding for as long as it is open (R-DOC-7).

## 6. Versioning

The `emergency` verb is the home for later dr and bootstrap options; each is its own subcommand with its own requirement and does not change this contract.

## 7. Tests

Planned: refusals (wildcard, name, match-all network, WAN side without `--from`); the rule and the listener exist only for the stated source and port; they are removed at expiry, at `off` and at the end of the time after a restart; the added address is removed only if it was added; allowed on a managed box; the token is printed once and never logged; doctor shows it open.
