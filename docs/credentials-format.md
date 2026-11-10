# Credentials file format (v1)

Where and how API tokens for this repo's tooling are stored on a workstation. The
format is deliberately plain so it stays readable and parseable for years without any
dependency: an INI file read with Python's stdlib `configparser`.

## Location and protection

| Item | Rule |
|---|---|
| Directory | `credentials/` at the repo root, mode `0700`, **git-ignored** (`/.gitignore` ignores everything in it except `README.md` and `*.example`) |
| File | `credentials/forgejo.ini`, mode `0600`, owner = the user running the tools |
| Alternative root | env `DMZ_CREDENTIALS_DIR` points elsewhere (for example `~/.config/dmz/credentials`) |
| Backups | the password manager is the system of record; never commit, email, or paste the file |

Tools **must refuse** a file or directory readable by group/other, and must never print
a token or password (not in logs, errors, `--debug` output, or INDEX files).

To confirm the folder is ignored: `git check-ignore -q credentials/forgejo.ini` exits 0.
The same command on `credentials/forgejo.ini.example` and `credentials/README.md` exits 1
(those two are meant to be tracked).

## Syntax

- UTF-8 text, INI syntax, `#` or `;` comments on their own lines, `key = value`.
- One **section per profile**; the section name is the profile name (for example
  `ci-auditor`). A file may hold several profiles (different accounts or servers).
- Keys are case-insensitive. Values are not quoted. No inline comments.
- Unknown keys are ignored (forward compatible); unknown **format numbers** are an error.

## Keys (format 1)

| Key | Required | Meaning |
|---|---|---|
| `format` | yes | integer, `1`. Bumped only for incompatible changes; readers refuse a higher number |
| `url` | yes | server base URL, no trailing slash, `https://` (a tool may refuse `http://` unless `--insecure`) |
| `username` | yes | the account the token belongs to; checked against the API (`/api/v1/user`) |
| `token` | one of | the access token |
| `token_file` | one of | path (relative to the credentials dir) of a file holding only the token; used if `token` is absent |
| `repo` | no | default `owner/name` for tools that need one |
| `scopes` | no | informational list, comma-separated, for humans and audits |
| `created` | no | `YYYY-MM-DD` |
| `expires` | no | `YYYY-MM-DD`; tools warn from 14 days before and refuse after |
| `password` | no | account password, **only** for the web-session fallback (logs/artifacts when web routes reject token auth). Omit it unless needed |
| `note` | no | free text |

Resolution order for a value: command-line flag, then environment
(`FORGEJO_URL`, `FORGEJO_TOKEN`, `FORGEJO_USER`, `FORGEJO_PASSWORD`, `FORGEJO_PROFILE`),
then the file. The default profile is `ci-auditor`.

## Example

```ini
[ci-auditor]
format   = 1
url      = https://git.ashbyte.com
repo     = joshua/linux-dmzctl
username = ci-auditor
token    = <token shown once when created>
scopes   = read:repository,read:user
created  = 2026-10-10
expires  = 2027-01-08
```

A template is committed as `credentials/forgejo.ini.example`.

## Operations

- **Create:** create the read-only `ci-auditor` account on the forge and its token (the account guide is not kept in this repository), then
  `install -m 0600 credentials/forgejo.ini.example credentials/forgejo.ini` and edit it.
- **Rotate:** generate a new token, replace `token` and `created`/`expires`, revoke the
  old token on the server, run `python3 tests/rig/ci_logs.py whoami` to confirm.
- **Revoke:** delete the token on the server (Settings -> Applications), then remove the
  profile or file. A leaked token is revoked first, investigated second.
- **Audit:** `ls -l credentials/` must show `drwx------` and `-rw-------`.

## Compatibility promise

Format 1 files keep working: new keys may be added (and ignored by old tools); no key
changes meaning; a change that would break a format-1 reader gets `format = 2` and a
new section in this document, with the old one kept.
