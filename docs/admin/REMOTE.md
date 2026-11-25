# Remote operation over SSH (Q-REMOTE-1, option C)

`dmzctl --host [user@]fw[:port]` and `dmz-mcp` (with `"host"`) reach the dmzd API of a firewall through SSH. Authentication is the SSH key; there is
no new network listener and no token. Each key is bound on the firewall to a scope and a name.

## How it works

`ssh fw dmzd proxy --scope S --name N` is the forced command of the key. `dmzd proxy` reads HTTP/1.1 requests on stdin, checks each against the
key's scope (the same method+path table the token auth of the network listener uses, `api.NeedScope`), relays allowed ones to the root-only unix
socket `/run/dmz/dmzd.sock`, and writes the answers to stdout. A call above the scope gets `403` and a message naming the scope needed. Every
plan, apply, confirm, rollback, sync call and alert ack, allowed or refused, is written to `/var/log/dmz/api-audit.log` with the actor
`ssh:<name>`.

Scopes, lowest first: `read` (status, doctor, config, version), `plan` (adds validate and plan), `apply` (adds apply, confirm, rollback), `admin`
(adds tokens and the audit log, and the changes that only `admin` may make: the HA peer, the overlay peer keys and endpoints, the tunnel broker URL and any `*_file` key, R-SEC-39). A higher scope includes the lower ones. The `peer` scope is for the token a node holds for its HA peer and is not a key scope: it does what `apply` does and may fetch key material (R-SEC-40).

## Setup on the firewall

The socket is root-only, so the key goes to root's `authorized_keys`, locked to the proxy. Use one line per person and key:

```
command="dmzd proxy --scope plan --name alice",restrict ssh-ed25519 AAAAC3...  alice@laptop
```

`restrict` turns off the shell, pty, port, agent and X11 forwarding. With a forced `command=` the client's own command words are ignored, so the
scope cannot be raised from the client. Give an operator `plan` to review changes and `apply` only to the people who may change the firewall
(`apply` keeps the rollback timer: the change is undone unless confirmed).

Without a forced command, any SSH user who can run `dmzd proxy` chooses their own scope: only forced-command keys are scoped. Admins who have
shell access can still ssh in and run `dmzctl` on the box.

## Setup on the workstation

`dmzctl` and `dmz-mcp` come in the package `dmzd-tools`. On an Arch workstation:

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install; later updates come with the rest of the system (sudo pacman -Syu)
    sudo pacman -Sy dmzd-tools

```sh
ssh-keygen -t ed25519 -f ~/.ssh/id_dmz -C alice@laptop     # send ~/.ssh/id_dmz.pub to the admin
ssh root@fw true                                           # once: accept and check the host key (known_hosts)
dmzctl --host root@fw --identity ~/.ssh/id_dmz status
export DMZCTL_HOST=root@fw DMZCTL_IDENTITY=~/.ssh/id_dmz   # or set them in your shell profile
```

`ssh` runs with `BatchMode=yes` (no password prompt) and `StrictHostKeyChecking=yes`: an unknown or changed host key is refused, never accepted
silently, and it is never turned off. Keys in an agent or on a hardware token work as usual. Agent, X11 and port forwarding are off.

Remote commands: `status`, `doctor`, `config`, `validate [file]`, `plan`, `apply [--check]`, `confirm`, `rollback`. `-c FILE` names a local config
to send (otherwise the firewall's own is used). `secret`, `migrate`, `diagram`, `setup`, `bootstrap` and the diagnostics that read the local
system (`ha`, `conn`, `fw`, `dhcp`, `dns`, ...) are local-only and say so; run them on the box.

## Rotate and revoke

Rotate: generate a new key, add its line, test it, delete the old line. Revoke: delete the key's line from `authorized_keys`. A running session
ends with its connection; the change takes effect for the next login. Check who did what: `grep ssh:alice /var/log/dmz/api-audit.log`.

## Never forwarded, and limits

- The client's `Authorization`, cookies and every header except `Content-Type` and `Accept` never reach dmzd; only `Content-Type` of the answer
  comes back. No token exists on this path.
- A request needs a `Content-Length`; chunked bodies, upgrades, absolute URLs, `..` and percent-encoded paths are refused (the scope is decided on
  the path as sent, so it must be the path dmzd routes on).
- Limits: 64 KiB of request line and headers, 4 MiB request body, 16 MiB answer. The client uses one ssh connection per call.
- `dmzd proxy --socket PATH --audit FILE` override the defaults.

## dmz-mcp

Set `"host": "plan@fw.example"` (and optionally `"identity": "~/.ssh/id_dmz_mcp"`) in `~/.config/dmz/mcp.json` instead of `url`/`socket` (see
[MCP.md](MCP.md)). Use a key whose line says `--scope plan`; apply tools appear only with `allow_apply: true`, and a `plan` key is refused by
the firewall anyway. The model never sees a token or key: only the host name.
