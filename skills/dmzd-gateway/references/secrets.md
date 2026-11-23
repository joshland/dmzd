# Secrets: how the user handles them without the model

Where secrets live: files named in `gateway.yml` by `*_file` keys (examples: `ha.auth_pass_file`, `ha.sync_key_file`, `wan.ipv6.tunnel.update.password_file`, `routing.ospf.areas[].interfaces[].auth.key_file`). The file is root-owned, mode 0600 (no group or other bits). dmzd's API tokens are shown once at creation and only their hash is stored.

## Commands the user runs themselves

| Need | Command |
|---|---|
| a random shared secret (VRRP password, sync key) | `! dmzctl secret generate /etc/dmz/ha/vrrp.secret` (VRRP passwords are at most 8 characters: `--kind hex --bytes 4`) |
| a WireGuard private key | `! dmzctl secret generate /etc/dmz/wg.key --kind wg` |
| a value only the user has (a tunnel broker password) | `! dmzctl secret set /etc/dmz/he/update.secret` (prompts without echo, twice; refuses a pipe, so a script cannot feed or capture it) |
| see what is missing or too open | `dmzctl secret check` (names, status, mode, size only) |
| an API token | the user runs, in their own terminal: `umask 077; ssh root@FIREWALL 'dmzd token create assistant plan' > ~/.config/dmz/plan.token` (the token goes straight into the file, shown once; never use `!` for this, and never `cat` it). See `docs/admin/MCP.md` in the dmzd repo |

In Claude Code, `!` runs the command in the session so its output goes to the user, but it still lands in the transcript: **only run commands whose output is safe** (the ones above print paths, never values). Do not use `!` with `cat` on a secret.

## `permissions.deny` (suggest this in the user's `.claude/settings.json`)

```json
{
  "permissions": {
    "deny": [
      "Read(/etc/dmz/**)",
      "Read(**/*.secret)",
      "Read(**/*.key)",
      "Read(**/*.token)",
      "Read(~/.config/dmz/**)",
      "Bash(cat /etc/dmz/*)",
      "Bash(sudo cat /etc/dmz/*)"
    ]
  }
}
```
(`gateway.yml` itself holds no secret; if the user wants it readable, allow `Read(/etc/dmz/gateway.yml)` after the deny list.)

## If a secret shows up anyway

Stop, do not repeat it, tell the user it is exposed and should be rotated (`dmzctl secret generate --force PATH`, or for a token `dmzd token revoke`), and continue with the path only.
