#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Which dependencies have a newer release (warn only, never fails because of one).

Checks every go.mod in the repository (direct requirements and `tool` entries; indirect ones only with --all), the Go toolchain against the
newest patch of its minor line, and the Zig compiler the Kea hook needs against the newest release of its minor line. Network: the Go module
proxy (through `go list -m -u`), go.dev and ziglang.org; a source that cannot be reached is reported as "unknown", not as a failure.
Exit 0 always, unless --strict (then 1 when something is behind). Run: `make deps`. The weekly workflow is .forgejo/workflows/deps-check.yml."""
import argparse, json, os, re, subprocess, sys, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sh(args, cwd=ROOT, timeout=120):
    try:
        r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def fetch(url, timeout=20):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read().decode()
    except Exception:
        return None


def vkey(v):
    return [int(x) for x in re.findall(r"\d+", v)[:3]] + [0, 0, 0]


def gomods(everything):
    """-> list of (module file, [(path, current, latest or None, indirect)])"""
    out = []
    for dirpath, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", ".claude", "zig-ref", "node_modules", "ci-logs")]
        if "go.mod" in files:
            rc, so, se = sh(["go", "list", "-m", "-u", "-json", "all"], cwd=dirpath, timeout=180)
            rows = []
            tools = re.findall(r"^\s+(\S+)$", (re.search(r"^tool \((.*?)^\)", open(os.path.join(dirpath, "go.mod")).read(), re.S | re.M) or [None, ""])[1], re.M)
            if rc == 0:
                dec, buf = json.JSONDecoder(), so
                while buf.strip():
                    obj, idx = dec.raw_decode(buf.lstrip())
                    buf = buf.lstrip()[idx:]
                    if obj.get("Main"):
                        continue
                    ind = bool(obj.get("Indirect"))
                    if ind and not everything and not any(t == obj["Path"] or t.startswith(obj["Path"] + "/") for t in tools):
                        continue
                    rows.append((obj["Path"], obj.get("Version", ""), (obj.get("Update") or {}).get("Version"), ind))
            else:
                rows.append(("(go list failed: %s)" % se.strip()[:100], "", None, False))
            out.append((os.path.relpath(os.path.join(dirpath, "go.mod"), ROOT), rows, rc == 0))
    return out


def go_toolchain():
    rc, so, _ = sh(["go", "version"])
    m = re.search(r"go(\d+\.\d+(?:\.\d+)?)", so)
    cur = m.group(1) if m else None
    body = fetch("https://go.dev/dl/?mode=json")
    latest = None
    if cur and body:
        minor = ".".join(cur.split(".")[:2])
        vs = [r["version"][2:] for r in json.loads(body) if r["version"][2:].startswith(minor + ".") or r["version"][2:] == minor]
        latest = max(vs, key=vkey) if vs else None
    return cur, latest


def zig():
    rc, so, _ = sh(["zig", "version"])
    cur = so.strip() if rc == 0 else None
    body = fetch("https://ziglang.org/download/index.json")
    latest = None
    if cur and body:
        minor = ".".join(cur.split(".")[:2])
        vs = [k for k in json.loads(body) if re.fullmatch(r"\d+\.\d+\.\d+", k) and k.startswith(minor + ".")]
        latest = max(vs, key=vkey) if vs else None
    return cur, latest


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--all", action="store_true", help="include indirect Go modules")
    ap.add_argument("--strict", action="store_true", help="exit 1 when something is behind")
    a = ap.parse_args()
    behind = 0
    print("dependency updates (warn only)\n")
    for mod, rows, ok in gomods(a.all):
        print(f"{mod}")
        for path, cur, new, ind in rows:
            tag = " (indirect)" if ind else ""
            if new:
                behind += 1
                print(f"  WARN  {path}{tag}: {cur} -> {new}")
            else:
                print(f"  ok    {path}{tag}: {cur}" if cur else f"  ??    {path}")
        if not ok:
            print("  (network needed: the module proxy was not reachable)")
    for name, (cur, latest) in (("Go toolchain", go_toolchain()), ("Zig (kea-leaselink hook)", zig())):
        if cur is None:
            print(f"\n  ??    {name}: not installed")
        elif latest is None:
            print(f"\n  ??    {name}: {cur} (latest unknown: no network)")
        elif vkey(latest) > vkey(cur):
            behind += 1
            print(f"\n  WARN  {name}: {cur} -> {latest}")
        else:
            print(f"\n  ok    {name}: {cur}")
    print(f"\n{behind} behind" if behind else "\nnothing behind")
    if behind:
        print("::warning::%d dependencies or toolchains have a newer release (see the list above)" % behind)
    return 1 if (a.strict and behind) else 0


if __name__ == "__main__":
    sys.exit(main())
