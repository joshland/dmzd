# dmz-mcp: the dmzd tools for an AI assistant

`dmz-mcp` is a stdio MCP server (design: `docs/dev/design/ai-skill-mcp.md`, decision `docs/decision/Q-AI-1.md`). It runs as your user,
never as root, and gives an assistant tools to validate, render, diagram and check a `gateway.yml`, and to plan (and, when you
enable it, apply) a change on a dmzd. It never sees a token, a key or a secret file.

## Set it up with one command

On the workstation where the assistant runs (after *Install it* below, so `dmz-mcp` is on your PATH):

    dmz-mcp setup --host root@fw.example

It reads the firewall's API certificate over ssh and pins it (it never trusts a certificate on first use), creates a plan-scope token
on the firewall and streams it into `~/.config/dmz/plan.token` (mode 0600; the token is never printed), writes `~/.config/dmz/mcp.json`
(mode 0600) and registers `dmz` in each AI tool it finds: Claude Code, Claude Desktop, Codex CLI, Gemini CLI and OpenCode. Then it
calls the status route once and tells you the next step (restart the app, or start a new session).

- `dmz-mcp setup --list` shows every tool, whether it is supported and whether it is installed here. `--harness claude-code,opencode`
  names the ones to register (default `auto`: the installed ones).
- `--dry-run` prints every file it would write and every command it would run, and writes nothing and creates no token.
- `--allow-apply` also creates an apply-scope token and enables `dmz_apply`, `dmz_confirm` and `dmz_rollback`. Only use it on purpose.
- `--allow-capture` also creates a capture-scope token (`dmzd token create NAME capture`, written to `~/.config/dmz/capture.token`, mode 0600) and enables `dmz_capture`, with a warning: a capture sees other people's traffic. It is off by default; a capture token can do nothing but capture.
- An existing token file, config or `dmz` entry is never replaced without `--force`; the config change is shown first and the old config
  is kept as `mcp.json.bak-<time>`. A second run changes nothing in the tools it has already registered.
- ChatGPT, VS Code, Cursor and Pi are not supported (`--list` says why): ChatGPT connects only to remote servers, and the others' file
  formats could not be confirmed from their documentation.

The steps below are what the command does, by hand, and stay the reference for a setup it cannot make.

## Install it (Arch workstation)

On Debian, Ubuntu, Fedora, CentOS Stream or RHEL, install `dmzd-tools` with apt or dnf as [install/INSTALL-OTHER.md](../install/INSTALL-OTHER.md) says, then go on with *Configure it* below.


`dmz-mcp` is in the package `dmzd-tools` (with `dmzctl`; no daemon, no root-only files), from the dmzd repository. On the workstation where the assistant runs:

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install; later updates come with the rest of the system (sudo pacman -Syu)
    sudo pacman -Sy dmzd-tools

Success: `dmz-mcp --version` prints its version. A signature error means step 1 was skipped. Other distributions: there is no apt or dnf repository yet
([INSTALL.md](../install/INSTALL.md) section 2).

## Configure it

Create `~/.config/dmz/mcp.json` (or point `DMZ_MCP_CONFIG` at another file). It must be mode 0600 and owned by you; `dmz-mcp`
refuses to start otherwise and names the file.

```json
{
  "url": "https://fw.example:8443",
  "socket": "",
  "cert_sha256": "<64 hex characters: the SHA-256 of the API certificate>",
  "token_file": "~/.config/dmz/plan.token",
  "apply_token_file": "",
  "allow_apply": false
}
```

- `url` or `socket` (the unix socket of the API, root-only: then no token is sent). `url` needs `cert_sha256`, the pin of the
  certificate (the same value `dmzctl` shows for a peer); the certificate is checked against the pin, not the system roots.
- `token_file` holds a plan-scope token. It is read at each call, trimmed, and kept in memory only. It must be mode 0600.
- `apply_token_file` and `allow_apply: true` together enable `dmz_apply`, `dmz_confirm` and `dmz_rollback`. Without both, those
  three tools do not appear at all.
- `capture_token_file` and `allow_capture: true` together enable `dmz_capture` (R-AI-13); without both the tool does not appear at all. See *Packet capture* below.
- Without a config, the local tools (`dmz_validate`, `dmz_render`, `dmz_diagram`, `dmz_features`, `dmz_secrets_check`) still work. `dmz_test` runs the self-test of the box in the daemon over the API (R-CLI-47).

Instead of `url`/`socket`, `"host": "plan@fw.example[:port]"` (and an optional `"identity"` key file) reaches dmzd over SSH with a scoped
key and no token: see [REMOTE.md](REMOTE.md). With `host`, `allow_apply: true` alone enables the apply tools (the firewall enforces the key's scope).

No token, key or password can be given as a flag, an environment variable or a tool argument.

## Packet capture (`dmz_capture`)

`dmz_capture` asks the firewall for one short, targeted packet capture and returns a summary with findings and hints, so the assistant can tell, for example, that a private LAN address is leaving the WAN without NAT. It is off unless you turn it on (`dmz-mcp setup --allow-capture`, or a `capture_token_file` and `"allow_capture": true` by hand).

- **Where it runs.** On the firewall, in dmzd, as root, with a `tcpdump` made from typed fields only. dmz-mcp forwards the fields; the assistant can never send a tcpdump expression, and an unknown field is refused.
- **What it may ask for.** An interface of the configuration (the WAN or a LAN zone), at least one host or port (at most 4 of each), a protocol (`tcp`, `udp`, `icmp`, `icmp6`, `any`), a direction (`in`, `out`, `both`), `max_packets` (default 100, at most 500), `max_seconds` (default 10, at most 30) and `snap_len` (default 96, at most 128). A value above a limit is refused, not cut down. Headers only: no payload is captured or returned.
- **One at a time.** A second capture while one runs is answered `429`. Every capture is one line in the audit log with the token's name, the filter, the limits, how many packets were seen and the ids of the findings.
- **The answer.** The first 100 packets (time, interface, protocol, addresses, ports, TCP flags, length) and the findings: `missing-nat` (a private source leaves the WAN; hint: `dmzctl doctor`, `dmzctl conn nat-heal`, R-NAT-8 to R-NAT-10), `not-forwarded`, `no-reply`, `rst-storm`, `icmp-unreachable`. Addresses are shown as seen; secrets are still redacted.
- **How to use it.** Capture both sides of one flow: the LAN interface, then the WAN interface with direction `out`, and compare. Capture only what the question needs.
- **The token.** A `capture` token works on `POST /v1/capture` and nothing else (it cannot read, plan or apply); `admin` may capture too. By hand: `ssh root@fw.example 'dmzd token create assistant-capture capture' > ~/.config/dmz/capture.token`, then `chmod 600` it. Capture tokens are common to an HA pair like the other access tokens.

## The HA sync state

`dmz_sync_status` (R-AI-10, read only, the plan token) answers on an HA node: this node's `ha.role` and VRRP state (MASTER or BACKUP),
the sync switch (on, or off with who, when and why), the last push and key sync (ok or failed, the cause and what to do), whether the
peer's API answers, and the drift: `in_sync`, the shared sections that differ, the zone keys that differ, both builds and a pair protocol
skew, with a short reading. A drift is fixed on the primary: correct it there and run `sudo dmzctl ha sync push` on it yourself (R-CLI-87).
dmz-mcp has no push tool and never suggests editing the standby.

## Metrics, Prometheus and Grafana (troubleshooting and tuning)

Seven read-only tools (R-AI-9): `dmz_metrics` (the box's metrics now, filtered), `dmz_rates` (per-second rates from two readings, errors by
default; no Prometheus needed), `dmz_alerts`, `dmz_observability` (what is reachable: dmzd's metric sets, Prometheus and its dmzd jobs,
Grafana and its dashboards), `dmz_prom_query` and `dmz_prom_range` (history, summarised per series with a sparkline), and `dmz_grafana_links`.
The plan token covers the dmzd ones. For history, name your Prometheus and Grafana in the same config:

```json
{
  "url": "https://192.168.1.1:8443",
  "cert_sha256": "...",
  "token_file": "~/.config/dmz/plan.token",
  "prometheus": {"url": "http://prometheus.lan:9090", "token_file": "", "ca_file": ""},
  "grafana": {"url": "https://grafana.lan", "token_file": "~/.config/dmz/grafana.token"}
}
```

`token_file` (a bearer token, mode 0600, same rules as above) and `ca_file` (a PEM CA for a private certificate) are optional. Without
`prometheus`, the tools try `http://127.0.0.1:9090` (a Prometheus on the same machine) and nothing else; without `grafana`,
`http://127.0.0.1:3000`. A Grafana viewer token lets `dmz_observability` list which dmzd dashboards are loaded. No other address is contacted
and no network is scanned. The scrape jobs and dashboards are in `contrib/observability/` ([OBSERVABILITY.md](OBSERVABILITY.md)).

## Create the tokens yourself

On your workstation, run this yourself (the token goes from the firewall's stdout straight into your file; it never reaches a
chat). It creates a plan-scope token (it can plan and read, not apply):

```sh
umask 077
ssh root@fw.example 'dmzd token create assistant plan' > ~/.config/dmz/plan.token
chmod 600 ~/.config/dmz/plan.token
```

Create an apply-scope token the same way (`dmzd token create assistant-apply apply`) only if you want the assistant to apply, and
store it in a separate file. Do not paste
either token into a chat.

## Register it in Claude Code

```sh
claude mcp add dmz -- dmz-mcp
```

## Register it in Claude Desktop

`claude mcp add` configures Claude Code only. Claude Desktop reads its own file: on Linux `~/.config/Claude/claude_desktop_config.json` (macOS
`~/Library/Application Support/Claude/`, Windows `%APPDATA%\Claude\`). Add the server to `mcpServers` (keep any servers already there):

```json
{
  "mcpServers": {
    "dmz": {
      "command": "/usr/bin/dmz-mcp",
      "args": [],
      "env": {"SSH_AUTH_SOCK": "/run/user/1000/ssh-agent.socket"}
    }
  }
}
```

- Give the full path: an app started from a launcher does not get your shell's `PATH`.
- `env` is needed only when the key in `mcp.json` has a passphrase held by an agent: the app does not get your shell's `SSH_AUTH_SOCK` either. Use your
  own socket (`echo $SSH_AUTH_SOCK` in a terminal) and user id. `dmz-mcp` runs ssh with `BatchMode=yes`, so without the agent it fails instead of asking.
- Quit the app completely (the tray icon too) and start it again; the server appears under the tools (the hammer or connectors menu).
- Its log is `~/.config/Claude/logs/mcp-server-dmz.log` on Linux: a refused config (mode not 0600), a missing key or an unknown host key is named there.
- On Linux, Claude Desktop is a community build (Anthropic ships it for macOS and Windows); the config file is the same.

## Secret files

A config never holds a secret inline: it names secret files with `*_file` keys. Make them yourself in a terminal:

```sh
dmzctl secret generate /etc/dmz/ha/vrrp.secret --kind hex --bytes 4   # random material (a VRRP password is at most 8 characters), mode 0600, prints only the path
dmzctl secret set /etc/dmz/ha.sync.key                  # a value typed with no echo
dmzctl secret check gateway.yml                         # which files the config needs, and their state
```

`dmz_secrets_check` lists the same state and prints these commands for you to run. It never sets or reads a value.

## What it never does

- It never reads a secret file (a path ending in `.secret`, `.key` or `.token`, or any file under `/etc/dmz/` except
  `gateway.yml`), and it refuses a `path` outside your home directory and the current directory, or a symlink to such a place.
- It never returns a token, a key, a PEM block, a password or a secret file's content. Every reply and every log line goes
  through a redaction filter; an input that holds a secret-looking value is refused and the error names the argument.
- It never applies without a plan: `dmz_apply` takes the hash of the last `dmz_plan` of the session, and a different or
  older hash is refused.
- It never runs as root and never writes a configuration file.
