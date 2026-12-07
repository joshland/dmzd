# Contract: secret write and presence (`/v1/secrets`)

Q-SEC-4 (owner, 2026-11-19: "We should have write-only endpoints for updating secrets - either from api or tf ... I don't want the secrets going down the write from the firewlal, but setting secrets is somethign we should be able to do. We also need to ahve a way to determine if a secret has been supplied"). Requirements: R-API-10, R-API-11, R-API-12, R-SEC-42, R-SEC-43, R-AI-8 ([api](../spec/api.md), [security](../spec/security.md), [ai](../spec/ai.md)).

## 1. Parties and direction

- **Writer**: `dmzctl secret set --host`, the Terraform provider resource `dmz_secret`, a future API wrapper. It sends a value to the firewall. Nothing ever sends a value back.
- **Receiver**: `dmzd` (`internal/api`), which writes the file through `secretfiles.Write` (R-SEC-38, R-SEC-41).
- **Asker** of presence: `dmzctl secret check`, the provider's read-only attributes, a UI. It receives metadata only.

## 2. Transport and authority

| | Rule |
|---|---|
| Transport of a write | TLS only: the network listener (TLS 1.3, R-API-3), or the root-only unix socket (reached by `dmzctl --host` inside the SSH channel, R-SEC-39). A request that is neither (no TLS state and not the unix socket) is refused 403 and nothing is written. |
| Scope of a write | `admin` (R-API-2); on the provisioning listener (R-SEC-48, 127.0.0.1:8443 while provisioning is open) `apply`, the webbs token's scope ([Q-SEC-8](../decision/Q-SEC-8.md) A). Checked twice: by the token check (network) and in the handler, from the scope of the caller (the key's scope the SSH proxy passes, R-SEC-39). Below admin: 403, nothing written. |
| Scope of presence | `apply` (a `read` or `plan` token may not learn which secrets exist). |
| Body limit | 16 KiB for the request (`MaxSecretBody`); a value of at most 4096 bytes. Over: 413, nothing written. |
| Audit | Every call is audited (R-SEC-37); a write is level `alert`; the line carries actor, source, method, path (which names the key), status, and **no body hash** (a hash of a short secret is the secret to a guesser). |

## 3. Messages

### `PUT /v1/secrets/{key}`

`{key}` is the dotted key of a `*_file` reference of the configuration on the box, list items with their index (`ha.auth_pass_file`, `routing.ospf.areas[0].interfaces[1].auth.key_file`; percent-encoding is accepted), or, when the configuration does not reference it yet, the Table pattern of a key that is not in a list (it writes that key's default file, e.g. `wan.ipv6.tunnel.update.password_file` writes `/etc/dmz/he/update.secret`). Any other key: 404.

Request (`application/json`): `{"value": "<text>", "force": false}`. `value` is required, non-empty, at most 4096 bytes, one line (a newline inside is refused; one trailing newline is dropped). `force` defaults to false.

Response 200: `{"key", "path", "set": true, "size_class", "mtime", "replaced": bool}`. It holds no value, no exact length, no hash.

Errors (JSON `{"error": text}`; the text never contains the value or any part of it, nor the parser's own message about the body):

| Status | Cause |
|---|---|
| 400 | body is not the JSON above, value empty, value over the limit or with a newline |
| 403 | not TLS or unix socket; scope below admin (below apply on the provisioning listener); the path of the key fails `secretfiles.Confine` |
| 404 | unknown key |
| 409 | the file exists and `force` is not true (nothing changed) |
| 413 | body over 16 KiB |
| 500 | the file could not be written (the temp file is removed; the old file is intact) |

### `GET /v1/secrets` and `GET /v1/secrets/{key}`

`GET /v1/secrets` answers `{"secrets": [ENTRY...]}` with one entry per `*_file` reference of the configuration (`secretfiles.Needed`), in document order; `GET /v1/secrets/{key}` answers one ENTRY (404 for a key the configuration does not reference and that is not a Table default).

ENTRY: `{"key", "path", "kind", "purpose", "set": bool, "status", "size_class", "mtime"}`.

- `set` is true when a non-empty regular file is there (status `ok` or `bad-mode`); `status` is the `secretfiles.Inspect` word (`ok`, `missing`, `bad-mode`, `empty`, `symlink`, `not-file`, `unreadable`).
- `size_class` is `none` (no file), `empty`, `short` (1 to 16 bytes), `medium` (17 to 64), `long` (over 64). `mtime` is RFC 3339 UTC, absent when no file.
- There is **no** content, exact size, hash, owner or mode in the answer.

## 4. Semantics

- **Write-only.** No route, export, diff, render, backup, plan, report, error, log line or audit line returns or records the value. The file is read only by the component that uses it, through `secretfiles.Read` (R-SEC-38).
- **Atomic and confined.** The file is written to a mode 0600 temp file in its kind's directory (0700) and linked or renamed into place: never partial, never outside the directory (`Confine`, R-SEC-41); a symlink at the target is never followed.
- **Force.** Without `force` an existing file (or a symlink at the name) is never replaced (409). With `force` it is replaced atomically.
- **Idempotency.** A repeat with `force` and the same value replaces with the same content; without `force` it is 409.
- **Scope of effect.** A write does not change the configuration, does not plan or apply and does not restart a service: the file is read at the next apply or by the service that uses it.
- **HA.** Secrets are never synced to the peer: each node's secret is set on that node.

## 5. Failure behaviour

A failed write leaves the previous file as it was. The writer must not retry a 4xx. After a transport error the writer does not know whether the file was written: it asks presence (`mtime`) before retrying, or retries with `force`. The writer never logs the value; on a failure it reports the status and error text only.

## 6. Terraform: `dmz_secret`

- Attributes: `key` (required, replaces on change), `value` (required, **write-only**: never in plan or state; Terraform 1.11 or newer, older clients refuse the configuration), `value_version` (optional number: changing it re-sends the value, as a write-only value cannot show a change), `force` (optional bool, default true), and computed read-only `set`, `size_class`, `mtime`, `path`.
- Create and update: `PUT` with the value from the configuration (the value is read from the configuration, not from plan or state).
- Read: `GET /v1/secrets/{key}`; when `set` is false the resource is removed from state (it will be created again).
- Delete: forgets the resource; the file stays on the box (as `dmz_config`).

## 7. Versioning

Routes and fields may be added; a writer ignores unknown response fields. A change of a status or of the meaning of a field is a new route.

## 8. Tests

Daemon (`internal/api/secrets_test.go`): TestSecretPut_RAPI10_AtomicMode0600InTheKindsDirectory, TestSecretPut_RAPI10_ForceSemantics, TestSecretPut_RAPI10_ConfinedAndValidated, TestSecretPut_RSEC43_TLSAndAdminOnly, TestSecretPut_RSEC42_TheValueIsInNoOutput, TestSecretPresence_RAPI11_SetSizeClassMtimeNeverContent, TestSecretPresence_RAPI11_NeedsApplyScope.

CLI (`internal/ctl/secret`, `internal/ctl/remotecmd`): TestSecretCheck_RAI8_SameAnswerAsTheAPI, TestSecretCheck_RAI8_PrintPresence, TestSecretSet_RAI8_SendsTheValueAndPrintsNone, TestSecretSet_RAI8_NeedsATerminal, TestSecretCheck_RAI8_RemotePresence; doctor: TestDiagnose_RAPI11_UnsetSecretIsWarned.

Terraform provider (`terraform/internal/provider`): TestSecretResource_RAPI12_ValueIsWriteOnly, TestSecretResource_RAPI12_CreateSendsTheValueAndStoresNone, TestSecretResource_RAPI12_ErrorNeverHoldsTheValue, TestSecretResource_RAPI12_ReadIsPresenceOnly.
