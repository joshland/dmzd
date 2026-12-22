# Contract: firewall rules and aliases over the API

**Status:** built, gap (Q-FW-21 A; R-FW-60). Gap: the web UI does not call it yet. Component spec: [../spec/firewall.md](../spec/firewall.md) section 15.

## 1. Parties and direction

| Endpoint | Caller | Effect |
|---|---|---|
| `GET /v1/firewall/rules` | the web UI, a script | the document's `firewall.rules`, `firewall.aliases` and `firewall.groups`, and the document's hash |
| `GET /v1/firewall/rules/{id}` | the web UI, a script | one rule by its id |
| `POST /v1/firewall/edit` | the web UI, a script | a review: the document with one rule or alias added, changed, moved or deleted, and its plan; nothing is written |

The change itself is applied as any other: `POST /v1/apply` with the answer's document, then `POST /v1/confirm` (the rollback timer of R-APPLY).

## 2. Transport and authority

HTTP(S) on the API listener. The two reads need scope **`read`**; the edit is a review and needs **`plan`** (as `/v1/plan` and the home sections,
R-API-26); applying needs `apply`. A box whose configuration is managed elsewhere (R-CLI-57) refuses the edit with `400`.

## 3. Messages

`GET /v1/firewall/rules` answers `200 {"base": <SHA-256 of the document, hex>, "rules": [...], "aliases": [...], "groups": {...}, "lists": [...]}`,
each entry as the document writes it (keys in the document's order). `lists` is one entry per interface as `dmzctl fw rules --json` prints it, without `hits`
(R-FW-57; the page reads hits from the named counters in the metrics): `{"interface", "kind": "wan"|"zone"|"uplink"|"interface"|"vpn" (R-FW-61: the interface is the namespace's name), "zone" (a zone's name, for kinds zone and vpn), "networks", "rows": [{"num", "action", "proto", "from", "to", "ports",
"origin", "id", "counter", "disabled"}]}`, the fixed rows, the user rules (with `id`, the one `edit` names), the presets and the default in the
order they are decided; absent when the document on disk does not resolve. `GET /v1/firewall/rules/{id}` answers `200 {"base", "rule"}` or `404`.

`POST /v1/firewall/expand` takes `{"base", "key": "local_ports"|"lan_to_local", "zone"}` (R-FW-58): `dmzctl fw preset expand` as a review.
It answers `200 {"document", "plan", "summary"}` (the rules appended after the existing ones, the expanded part gone from the preset, every
other line and comment kept), `400` with the reason when the preset does not expand or nothing does (or when a zone's `to_local` would be left
empty, which only the CLI writes), `409` on a stale base.

`POST /v1/firewall/edit` takes `{"base", "kind": "rule"|"alias", "op": "add"|"change"|"move"|"delete", "id", "value", "at"}`:

- `base` is the hash the caller read; `id` is a rule's id or an alias's name; `value` is the entry as the document writes it (R-FW-52, R-FW-54);
- `add` puts `value` at `at` (from 0; the end when absent). A rule without an id gets `r-<8 hex>`; an id already in the document is refused;
- `change` replaces the entry; it keeps the id (a rule's `value` without one gets it; a different one is refused: delete and add to rename);
- `move` puts the entry at `at`; `delete` removes it.

It answers `200 {"document", "plan", "id"}`; `400 {"error"}` for an unknown kind or op, no such id, an id in use, a bad `at`, a `value` that is no
JSON object; `409 {"error", "stale": true}` when the document changed since `base`; `422 {"errors": [...]}` when the edited document does not
validate (an alias still named by a rule, a rule that breaks R-FW-52 to R-FW-54).

## 4. Semantics

The server edits the document it holds, keeping every other line and comment (the splice of R-API-31); the order of the list is the order rules are
decided (R-FW-55). One request is one change; a caller makes several by applying each answer before the next request, or by editing the
document itself and posting it to `/v1/apply`. A review is idempotent (it writes nothing); `base` keeps two pages from undoing each other's change.

## 5. Failure behaviour

Nothing is written by the edit; a lost answer costs nothing. A failed apply is rolled back as any other (R-APPLY); the rules then are those of the
kept document.

## 6. Versioning

`/v1/`; new optional fields in a request are ignored by an older node. The OpenAPI file (`internal/api/openapi.json`) lists the three endpoints with
their scope.

## 7. Tests

TestFwRules_RFW60_ByID (reads, each op, the refusals, the scopes, nothing written).
