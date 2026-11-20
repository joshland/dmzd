# report-24: the migrate-and-pair flow ends in "bad request": every webbs form is capped at 64 KiB, and the editor posts about six times the converted file

- **Status:** fixed in 1.40.45 (field proof pending)
- **Found:** 2026-11-19, owner, field test of an OPNsense import on a paired node: "highly awkward ... it continues to end in bad request or something else" (run 6e6ae8: pair ok, `import-loaded files=2`, `conversion-done mapped=25 review=5 not_migrated=14`, `step=converted`, then the session ended).
- **Area:** `internal/webbs/server.go` (`headers`), `edit.go`, `pair.go`
- **Requirements:** R-WEB-45 (new). Touches R-WEB-16 (conversion in the browser), R-WEB-32/36 (the editor), R-WEB-41 (the log).
- **Severity:** high: the first-run migration path cannot be completed.

## What happens

`headers` wrapped every request body in `http.MaxBytesReader(..., 64<<10)`. The import page converts in the browser and posts only the converted files and the report to `/edit/load` (the export never reaches the server, so its size is irrelevant). `/edit/load` itself still fit (the log shows `import-loaded`), but the editor's form, posted by Check or Save, carries `yaml`, `yaml_orig`, `yaml_peer`, `yaml_peer_orig`, the text and original of every section (`raw.*`, `rawo.*`) and every field of the section editors: about six times the file. Measured on the owner's real exports (converted with the browser's own `Convert`): single OPNsense 45 KB for one node (the owner's two-file import is about twice that), the HA sample 62 KB for one node (a pair about 120 KB), the pfSense sample 84 KB. Over 64 KiB, `r.ParseForm` fails and the handler answered a bare `bad request` (400) with no page and no log line. The same bare answers were on login, the draft, the pairing page and the guard (`forbidden`, `internal error`); the pairing channel capped a peer's whole draft at 256 KiB.

## Expected

Limits sized to the content per route; a refusal is a page that says what is wrong and what to do; every non-2xx is in the log; the placeholder-MAC state right after conversion (`FILL-IN-MAC-OF-...`, a box with no third NIC for ha0) gives a page that says what to do.

## Reproduction

`TestFlowRepro_RWEB45_Samples` (needs the owner's samples; skipped without them) fails on 1.40.44 with `400 "bad request"` on `/edit/check` for the pfSense sample (editor post 84028 bytes, cap 65536), and the HA sample is at 62273 bytes for one node. The permutation `TestFlowPerm_RWEB45_SourceTopologyFilesSizesMappings` posts the forms exactly as the rendered page emits them.

## Fix and test

R-WEB-45: per-route caps (`/edit/load|check|save` 32 MiB, the pairing draft 8 MiB, the rest 64 KiB); `refuse` renders a page (413 names the limit) for every refusal; `http-refused` log lines (route, status, reason, no values); a *What to do* hint for placeholder MACs and for a missing HA interface (the owner's open question about a pair with only two NICs is not decided here). Tests: `TestFlowRepro_RWEB45_PairedImportEditCheck`, `TestFlowPerm_RWEB45_*` (source, paired or single, 1/2/3 files, three MAC states, 0/100 KB/500 KB/2 MB exports, load/check/save/edit/invalid then fix, double submit, back-button re-post, restart, idle, limits, log, two-NIC box).

## Related

Slow editor on a very large file: a 2 MB converted file takes about 15 s to Check (section parser and diff); real files are 1-11 KB. Not changed. Report-19, report-20.
