#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate docs/dev/FILE-INDEX.md and docs/dev/FILE-INDEX.xlsx from docs/dev/file-index.data.json.

    python3 tools/gen-file-index.py            # write both files
    python3 tools/gen-file-index.py --check    # fail when either file differs from what the data would give

The JSON holds the rows (the one source of truth). A row's "c" entries are "relative/path.go|substring": the generator looks the substring up in
that file and writes file:line, so a moved line is followed on regeneration and a vanished one fails the run. Requirement ids in "q" are checked
against docs/spec/INDEX.tsv (a warning, not a failure, for Q- ids).

The xlsx is written with the standard library only (zipfile and XML text), so openpyxl is not needed. The output is deterministic.
"""
import json
import os
import re
import sys
import zipfile
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "docs/dev/file-index.data.json")
MD = os.path.join(ROOT, "docs/dev/FILE-INDEX.md")
XLSX = os.path.join(ROOT, "docs/dev/FILE-INDEX.xlsx")
SPEC_INDEX = os.path.join(ROOT, "docs/spec/INDEX.tsv")

COLS = ["Process", "Subcommand / role", "Path", "Access", "Mode / owner", "Purpose", "Rendered (never hand-edit)", "Requirement", "Source", "Notes"]
WIDTHS = [22, 26, 52, 34, 22, 60, 12, 18, 52, 50]


def load():
    with open(DATA, encoding="utf-8") as f:
        return json.load(f)


def resolve(entries, errors, where):
    out = []
    cache = {}
    for e in entries:
        rel, _, pat = e.partition("|")
        full = os.path.join(ROOT, rel)
        if rel not in cache:
            try:
                with open(full, encoding="utf-8", errors="replace") as fh:
                    cache[rel] = fh.read().split("\n")
            except OSError:
                cache[rel] = None
        lines = cache[rel]
        if lines is None:
            errors.append("%s: no such file %s" % (where, rel))
            continue
        for i, ln in enumerate(lines, 1):
            if pat in ln:
                out.append("%s:%d" % (rel, i))
                break
        else:
            errors.append("%s: %r not found in %s" % (where, pat, rel))
    return out


def spec_ids():
    ids = set()
    try:
        with open(SPEC_INDEX, encoding="utf-8") as f:
            for ln in f.read().split("\n")[1:]:
                if ln:
                    ids.add(ln.split("\t")[0])
    except OSError:
        return None
    return ids


def build(data):
    errors, warns = [], []
    ids = spec_ids()
    procs = {p["name"]: p for p in data["processes"]}
    order = [p["name"] for p in data["processes"]]
    rows = []
    for r in data["rows"]:
        if r["p"] not in procs:
            errors.append("row for unknown process %r" % r["p"])
        where = "%s / %s / %s" % (r["p"], r["s"], r["f"][:40])
        src = resolve(r.get("c", []), errors, where)
        for q in re.findall(r"R-[A-Z0-9]+-\d+", r.get("q", "")):
            if ids is not None and q not in ids:
                warns.append("%s: %s is not in docs/spec/INDEX.tsv" % (where, q))
        rows.append({"p": r["p"], "s": r["s"], "f": r["f"], "a": r["a"], "m": r.get("m", ""), "d": r["d"],
                     "r": r.get("r", ""), "q": r.get("q", ""), "src": ", ".join(src), "n": r.get("n", "")})
    return procs, order, rows, errors, warns


def path_tokens(f):
    """The individual absolute paths named in a row's path cell; a cell that is not a list of paths is one token."""
    parts = re.split(r",\s+| and |\s+\+\s+|\s+or ", f)
    toks = []
    for p in parts:
        p = p.strip()
        p = re.sub(r"\s*\(.*$", "", p)
        if p.startswith("/") and " " not in p:
            toks.append(p)
    if len(toks) >= 1 and len(toks) == len([x for x in parts if x.strip()]):
        return toks
    return [f]


def cell(s):
    return s.replace("|", "\\|").replace("\n", " ")


def md_table(rows):
    out = ["| Subcommand / role | Path | Access | Mode / owner | Purpose | Rendered | Requirement | Source | Notes |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append("| " + " | ".join(cell(x) for x in [r["s"], "`" + r["f"] + "`", r["a"], r["m"], r["d"], r["r"], r["q"], r["src"], r["n"]]) + " |")
    return "\n".join(out)


def shared(rows):
    byfile = {}
    for r in rows:
        for t in path_tokens(r["f"]):
            byfile.setdefault(t, []).append(r)
    res = []
    for t in sorted(byfile):
        ps = []
        for r in byfile[t]:
            if r["p"] not in ps:
                ps.append(r["p"])
        if len(ps) > 1 and t.startswith("/"):
            res.append((t, byfile[t], ps))
    return res


def make_md(data, procs, order, rows):
    n_proc = len([p for p in order if any(r["p"] == p for r in rows)])
    o = []
    o.append("# What touches what: processes and files on a node\n")
    o.append("An index of every program dmzd runs and the files each one reads, writes, creates or removes, for field-unit debugging and disaster recovery. "
             "Facts come from the code (the path constants in `internal/paths/paths.go` and the call sites named in the Source column); where the code was not traced to the end the Notes column says so.\n")
    o.append("**Generated.** Do not edit this file or the `.xlsx` by hand. The rows are in [file-index.data.json](file-index.data.json); regenerate both outputs with:\n")
    o.append("```\npython3 tools/gen-file-index.py\n```\n")
    o.append("`python3 tools/gen-file-index.py --check` fails when either output no longer matches the data, or when a Source anchor no longer exists in the code. "
             "The workbook ([FILE-INDEX.xlsx](FILE-INDEX.xlsx)) has the sheets *By process*, *By file* (one line per path, sorted, so every process touching a file is together) and *Notes*.\n")
    o.append("Conventions: paths are as on a node; `DMZ_ROOT` prefixes every path for tests and dry runs, `DMZ_CONFIG` or `-c` overrides the configuration path. "
             "*Rendered* = produced from the typed model by the render plan (or rewritten by the daemon from it); a hand edit is overwritten at the next apply. "
             "Source is `file:line` of the first line carrying the named anchor (the open, write or constant), resolved at generation time. "
             "Mode and owner are given only where the code (or the package tmpfiles line) sets one.\n")
    o.append("Counts: %d processes or groups, %d rows.\n" % (n_proc, len(rows)))
    o.append("## Contents\n")
    for p in order:
        if any(r["p"] == p for r in rows):
            o.append("- [%s](#%s)" % (p, re.sub(r"[^a-z0-9 -]", "", p.lower()).replace(" ", "-")))
    o.append("- [Shared files](#shared-files)\n")
    for p in order:
        pr = [r for r in rows if r["p"] == p]
        if not pr:
            continue
        o.append("## %s\n" % p)
        o.append("%s (%s)\n" % (procs[p]["desc"], procs[p]["kind"]))
        o.append(md_table(pr) + "\n")
    o.append("## Shared files\n")
    o.append("Files named by more than one process or group, one line each (a row naming several paths is split; a pattern such as `<name>` is not matched against its instances). "
             "The Access column repeats the whole Access cell of the row, which may also describe the row's other paths. "
             "Read it as: if this file is wrong, these are the programs to look at.\n")
    o.append("| Path | Processes (group) | Access per process |")
    o.append("|---|---|---|")
    for t, rs, ps in shared(rows):
        acc = "; ".join("%s: %s" % (r["p"] + (" / " + r["s"] if r["s"] else ""), r["a"]) for r in rs)
        o.append("| `%s` | %s | %s |" % (t, ", ".join(ps), cell(acc)))
    o.append("")
    o.append("## What is not covered\n")
    o.append("- Third-party daemons' own state (Kea leases beyond the CSV named above, conntrackd's runtime files, keepalived internals, dnsdist and Knot caches).\n"
             "- The `dmzd-migrate-wasm` browser build (`cmd/dmzd-migrate-wasm`), which runs in a browser and touches no node file.\n"
             "- Per-command detail for every `dmzctl` subcommand that only asks the daemon over the socket (status, fw, addr, dhcp, routing, ports, features, remote, diagram, conn and the like): they read the configuration and the socket and are covered by the *(all commands)* rows.\n"
             "- Package-manager actions of the apply (`pacman` and unit enable/disable); these are commands, not file ownership.\n")
    return "\n".join(o)


# ---- xlsx --------------------------------------------------------------------------------------------------------

def colname(i):
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def sheet_xml(header, body, widths, hdr_style=1, wrap_style=2):
    allrows = [header] + body
    x = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
         '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">']
    last = colname(len(header) - 1) + str(len(allrows))
    x.append('<dimension ref="A1:%s"/>' % last)
    x.append('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
             '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>')
    x.append('<sheetFormatPr defaultRowHeight="15"/>')
    x.append("<cols>" + "".join('<col min="%d" max="%d" width="%s" customWidth="1"/>' % (i + 1, i + 1, w) for i, w in enumerate(widths)) + "</cols>")
    x.append("<sheetData>")
    for ri, row in enumerate(allrows, 1):
        st = hdr_style if ri == 1 else wrap_style
        x.append('<row r="%d">' % ri)
        for ci, v in enumerate(row):
            x.append('<c r="%s%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (colname(ci), ri, st, escape(v)))
        x.append("</row>")
    x.append("</sheetData>")
    x.append('<autoFilter ref="A1:%s"/>' % last)
    x.append("</worksheet>")
    return "".join(x)


STYLES = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
          '<fonts count="2"><font><sz val="10"/><name val="Calibri"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>'
          '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
          '<fill><patternFill patternType="solid"><fgColor rgb="FF305496"/><bgColor indexed="64"/></patternFill></fill></fills>'
          '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
          '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
          '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
          '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
          '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>'
          '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')


def write_xlsx(path, sheets):
    """sheets: list of (name, header, body, widths)."""
    n = len(sheets)
    ct = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>']
    for i in range(n):
        ct.append('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1))
    ct.append("</Types>")
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wb = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>']
    wr = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
    for i, (name, _, _, _) in enumerate(sheets):
        wb.append('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(name), i + 1, i + 1))
        wr.append('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1))
    wb.append("</sheets></workbook>")
    wr.append('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' % (n + 1))
    parts = [("[Content_Types].xml", "".join(ct)), ("_rels/.rels", rels), ("xl/workbook.xml", "".join(wb)),
             ("xl/_rels/workbook.xml.rels", "".join(wr)), ("xl/styles.xml", STYLES)]
    for i, (_, h, b, w) in enumerate(sheets):
        parts.append(("xl/worksheets/sheet%d.xml" % (i + 1), sheet_xml(h, b, w)))
    tmp = path + ".tmp"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in parts:
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 5, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, text.encode("utf-8"))
    return tmp


def make_xlsx(path, data, procs, order, rows):
    def line(r, f=None):
        return [r["p"], r["s"], f if f is not None else r["f"], r["a"], r["m"], r["d"], r["r"], r["q"], r["src"], r["n"]]
    by_proc = [line(r) for p in order for r in rows if r["p"] == p]
    exp = []
    for r in rows:
        for t in path_tokens(r["f"]):
            exp.append((t.lower(), r["p"], r["s"], line(r, t)))
    exp.sort(key=lambda e: (e[0], e[1], e[2]))
    by_file = [e[3] for e in exp]
    sh = shared(rows)
    notes = [["Generated", "tools/gen-file-index.py from docs/dev/file-index.data.json. Do not edit this workbook."],
             ["Regenerate", "python3 tools/gen-file-index.py"],
             ["Paths", "As on a node. DMZ_ROOT prefixes every path for tests; DMZ_CONFIG or -c overrides the configuration path."],
             ["Rendered", "yes = produced by the render plan (or rewritten by the daemon from it); a hand edit is overwritten at the next apply."],
             ["Source", "file:line of the first line carrying the anchor named in the data file (the open, write or constant)."],
             ["Mode / owner", "Given only where the code or the package tmpfiles line sets one."],
             ["By file", "A row naming several paths appears once per path, sorted by path; a pattern such as <name> is not matched against instances."],
             ["Shared files", "%d paths are named by more than one process or group (listed in FILE-INDEX.md, section Shared files)." % len(sh)],
             ["Not covered", "Third-party daemons' own state; dmzd-migrate-wasm (browser); per-command detail of dmzctl commands that only use the socket; package-manager actions of the apply."],
             ["", ""]]
    for p in order:
        notes.append([p + " (" + procs[p]["kind"] + ")", procs[p]["desc"]])
    notes.append(["", ""])
    for r in rows:
        if r["n"]:
            notes.append(["%s / %s / %s" % (r["p"], r["s"], r["f"][:60]), r["n"]])
    return write_xlsx(path, [("By process", COLS, by_proc, WIDTHS), ("By file", COLS, by_file, WIDTHS),
                             ("Notes", ["Topic", "Note"], notes, [48, 140])])


def main():
    check = "--check" in sys.argv[1:]
    data = load()
    procs, order, rows, errors, warns = build(data)
    for w in warns:
        print("warning:", w, file=sys.stderr)
    if errors:
        for e in errors:
            print("error:", e, file=sys.stderr)
        return 1
    md = make_md(data, procs, order, rows)
    tmp = make_xlsx(XLSX + ".new", data, procs, order, rows)
    with open(tmp, "rb") as f:
        newx = f.read()
    os.remove(tmp)
    if check:
        try:
            ok = open(MD, encoding="utf-8").read() == md and open(XLSX, "rb").read() == newx
        except OSError:
            ok = False
        if not ok:
            print("docs/dev/FILE-INDEX.md or .xlsx is out of date: run python3 tools/gen-file-index.py", file=sys.stderr)
            return 1
        return 0
    with open(MD, "w", encoding="utf-8") as f:
        f.write(md)
    with open(XLSX, "wb") as f:
        f.write(newx)
    print("wrote %s (%d rows, %d processes) and %s" % (os.path.relpath(MD, ROOT), len(rows), len(order), os.path.relpath(XLSX, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
