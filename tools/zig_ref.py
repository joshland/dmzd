# SPDX-License-Identifier: GPL-2.0-only
"""Fetch the Zig source tarball of a release into zig-ref/zig-<version> (see tools/zig-ref.sh). Standard library only."""
import argparse
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
import urllib.request

INDEX_URL = "https://ziglang.org/download/index.json"
_REL = re.compile(r"^\d+\.\d+\.\d+$")


def _key(v):
    return tuple(int(x) for x in v.split("."))


def pick(index, version=None):
    """Return (version, tarball url, sha256) for the requested release, or the latest non-master release that has a src tarball."""
    if version is None:
        cands = sorted((v for v, e in index.items() if _REL.match(v) and isinstance(e, dict) and "src" in e), key=_key)
        if not cands:
            raise SystemExit("zig-ref: no release with a source tarball in the index")
        version = cands[-1]
    entry = index.get(version)
    if not isinstance(entry, dict) or "src" not in entry:
        raise SystemExit("zig-ref: version %s has no source tarball in the index" % version)
    src = entry["src"]
    url, sha = src.get("tarball", ""), src.get("shasum", "")
    if not url.startswith("https://") or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise SystemExit("zig-ref: the index entry for %s has no usable tarball url or sha256" % version)
    return version, url, sha


def safe_members(tf, dest):
    """Refuse members that would leave dest (absolute names, .., devices)."""
    root = os.path.realpath(dest)
    for m in tf.getmembers():
        target = os.path.realpath(os.path.join(dest, m.name))
        if not (target == root or target.startswith(root + os.sep)) or m.isdev():
            raise SystemExit("zig-ref: unsafe member in the tarball: %s" % m.name)
        yield m


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", help="release to fetch (default: the latest non-master release)")
    ap.add_argument("--dir", default=None, help="target directory (default: zig-ref in the repository root)")
    ap.add_argument("--index", default=INDEX_URL, help="index.json url or file")
    a = ap.parse_args(argv)
    root = a.dir or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "zig-ref")
    if os.path.exists(a.index):
        with open(a.index) as f:
            index = json.load(f)
    else:
        with urllib.request.urlopen(a.index, timeout=30) as r:
            index = json.load(r)
    version, url, sha = pick(index, a.version)
    out = os.path.join(root, "zig-" + version)
    if os.path.isdir(out) and os.listdir(out):
        print("zig-ref: %s already present" % out)
        return 0
    os.makedirs(root, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        tarball = os.path.join(tmp, "src.tar.xz")
        h = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as r, open(tarball, "wb") as f:
            for chunk in iter(lambda: r.read(1 << 20), b""):
                h.update(chunk)
                f.write(chunk)
        if h.hexdigest() != sha:
            print("zig-ref: sha256 mismatch for %s (got %s, index says %s)" % (url, h.hexdigest(), sha), file=sys.stderr)
            return 1
        stage = os.path.join(tmp, "x")
        os.mkdir(stage)
        with tarfile.open(tarball) as tf:
            tf.extractall(stage, members=safe_members(tf, stage))
        tops = os.listdir(stage)
        os.rename(os.path.join(stage, tops[0]) if len(tops) == 1 else stage, out)
    print("zig-ref: unpacked %s into %s (not built, not run)" % (version, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
