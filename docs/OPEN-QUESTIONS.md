# Open questions and decisions (dmzd)

The index of the questions the owner answered while dmzd was built, and the ones still waiting. The records are in [decision/](decision/); the formula's own
list is `../dmz-formula/docs/OPEN-QUESTIONS.md`.

## Open

| Id | Status | Question | What is needed |
|---|---|---|---|
| Id | Status | Question | What is needed |
|---|---|---|---|
| [Q-PKG-1](decision/Q-PKG-1.md) | open | the apply engine on Debian, Ubuntu, Fedora, CentOS | which distributions first; engine support per distribution (recommended) |
| [Q-RIG-2](decision/Q-RIG-2.md) | open | where the dmzd rig harness and workflows live (blocks T13) | A: an `impl` input in the formula's harness (recommended for the transition), B: a copy in dmzd, or C |

## Decided

| Date | Id | Question | Decision |
|---|---|---|---|
| 2026-10-27 | [Q-CLI-4](decision/Q-CLI-4.md) | dmzctl in-process or an API client | in-process now, API long term, local stays an option for root on the node |
| 2026-10-27 | [Q-CLI-5](decision/Q-CLI-5.md) | `dmz-setup --edit`, no HA | `enabled: false` and keep the rest; `--purge-ha` removes it |
| 2026-10-27 | [Q-CLI-6](decision/Q-CLI-6.md) | `--edit` and several LAN zones | required eventually; refused with a message until then |
| 2026-10-27 | [Q-CLI-7](decision/Q-CLI-7.md) | new HA secret on every `--edit` of the primary | keep it |
| 2026-10-27 | [Q-CLI-8](decision/Q-CLI-8.md) | request commands with an invalid config | refuse |
| 2026-10-27 | [Q-CLI-9](decision/Q-CLI-9.md) | small differences of the Go CLI and daemons | logged in DEVIATIONS.md |
| 2026-10-27 | [Q-FW-7](decision/Q-FW-7.md) | explain NAT line; R-VPN-26 case 1 in the renderer | explain follows the rules; renderer follows the reference until parity, then dmzd changes it |
| 2026-10-27 | [Q-HA-5](decision/Q-HA-5.md) | guard control socket on exit; the reload race | leave the socket; race fixed |
| 2026-10-27 | [Q-CLI-10](decision/Q-CLI-10.md) | `dmzctl status` when a tool is missing | show what can be shown, with a `! <tool> not available` line per missing tool |
| 2026-10-27 | [Q-CLI-11](decision/Q-CLI-11.md) | `vpn explain --from` outside the peer's networks | refuse; `--from` joins R-CLI-28 |
