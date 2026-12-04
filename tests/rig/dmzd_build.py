#!/usr/bin/env python3
"""Build dmzd on cliw and hand the binaries to the rig nodes (rig-suite with the `impl: dmzd` input). Stdlib only.

    dmzd_build.py build --ref REF --out FILE.tgz [--repo URL] [--go-version 1.27.1] [--cache DIR]
        cliw, in the coord job: clone the public repository at REF, make sure a Go toolchain new enough for go.mod exists
        (downloaded from go.dev, sha256 checked), build every cmd/* with CGO_ENABLED=0 -trimpath, write FILE.tgz
        (bin/<binaries>, VERSION, COMMIT). coord.py serves that file on tcp/8081 as /dmzd.tgz.
    dmzd_build.py fetch --url URL --out DIR [--bin-dir /usr/bin]
        every node job: download the tarball (retries), unpack to DIR (DIR/bin/...), install the binaries to /usr/bin (0755).

The nodes have no Go and reach only the client net and CI, hence a build on cliw and a transport through the coordinator.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request

STATE = "/var/lib/dmz-rig"
REPO = "https://git.ashbyte.com/Firewallers/dmzd.git"
MODULE = "git.ashbyte.com/Firewallers/dmzd"
GO_JSON = "https://go.dev/dl/?mode=json&include=all"
GO_TGZ = "https://go.dev/dl/{name}"
HOOK = "kea-leaselink"      # the Zig Kea hook (hook/kea-leaselink): installed to /usr/share/kea/scripts, not /usr/bin
HOOK_DIR_REL = os.path.join("share", "kea", "scripts")   # Kea's run_script hook only runs scripts below /usr/share/kea/scripts (rig run 330: "invalid path specified")
IRTT = "github.com/heistp/irtt/cmd/irtt"
IRTT_VERSION = "v0.9.2"   # the fixed-rate UDP probe of the HA and mesh phases (tests/rig/irttflow.py); pinned, verified by the module checksum database
CMDS = ("dmzd", "dmzctl", "dmz-client", "dmz-setup", "dmz-vpn", "dmz-ha-guard", "dmzd-witness", "dmzd-webbs", "dmz-mcp")
REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
VER_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,2}$")


class BuildError(Exception):
    pass


# ------------------------------------------------------------------ inputs
def check_ref(ref):
    """A branch, tag or sha: letters, digits and . _ / - only; not an option, no `..`."""
    if not ref or not REF_RE.match(ref) or ref.startswith("-") or ".." in ref:
        raise BuildError(f"ref {ref!r}: letters, digits and . _ / - only")
    return ref


def check_repo(url):
    if not re.match(r"^https://[A-Za-z0-9._/-]+$", url or ""):
        raise BuildError(f"repo {url!r}: an https URL without odd characters")
    return url


def check_go_version(v):
    if v and not VER_RE.match(v):
        raise BuildError(f"go version {v!r}: 1.27 or 1.27.1")
    return v


# ------------------------------------------------------------- go.mod, version
def parse_gomod(text):
    """(go, toolchain): the versions of the `go` and `toolchain` lines ('1.27', '1.27.1'), None when absent."""
    go = tc = None
    for ln in text.splitlines():
        m = re.match(r"^\s*go\s+([0-9][0-9.]*)\s*(?://.*)?$", ln)
        if m and go is None:
            go = m.group(1)
        m = re.match(r"^\s*toolchain\s+go([0-9][0-9.]*)\s*(?://.*)?$", ln)
        if m and tc is None:
            tc = m.group(1)
    return go, tc


def version_tuple(v):
    """'1.27.1' -> (1, 27, 1); '1.27' -> (1, 27, 0); 'go1.27rc1' and other suffixes are cut off."""
    nums = re.match(r"^(?:go)?([0-9]+(?:\.[0-9]+)*)", v or "")
    if not nums:
        return (0, 0, 0)
    t = tuple(int(x) for x in nums.group(1).split("."))
    return (t + (0, 0, 0))[:3]


def wanted_go(gomod_text, override=None):
    """The Go version to build with: --go-version, else the toolchain line, else the go line."""
    if override:
        return check_go_version(override)
    go, tc = parse_gomod(gomod_text)
    want = tc or go
    if not want:
        raise BuildError("go.mod has no go line")
    return want


def parse_version_go(text):
    """The Version string of internal/version/version.go (`var Version = "1.3.0"`)."""
    m = re.search(r'^\s*(?:var|const)\s+Version\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise BuildError("internal/version/version.go: no Version")
    return m.group(1)


def ldflags(version, short_sha):
    return f"-X {MODULE}/internal/version.Version={version}+{short_sha}"


def installed_go_version(go="go"):
    """The version of the go on PATH ('1.27.1'), None when there is none."""
    try:
        cp = subprocess.run([go, "version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"\bgo([0-9]+(?:\.[0-9]+)*)", cp.stdout or "")
    return m.group(1) if cp.returncode == 0 and m else None


def go_is_enough(have, want):
    return have is not None and version_tuple(have) >= version_tuple(want)


# ---------------------------------------------------------------- go download
def pick_release(releases, want):
    """From the go.dev JSON: (filename, sha256) of the linux/amd64 archive for `want`. 'want' with two numbers (1.27) picks the highest
    1.27.x that is not a pre-release; with three, exactly that one."""
    wt = version_tuple(want)
    exact = len(want.split(".")) >= 3
    best = None
    for rel in releases:
        v = rel.get("version", "")
        if re.search(r"(rc|beta)", v):
            continue
        t = version_tuple(v)
        if (t != wt) if exact else (t[:2] != wt[:2]):
            continue
        for f in rel.get("files", []):
            if f.get("os") == "linux" and f.get("arch") == "amd64" and f.get("kind") == "archive":
                if best is None or t > best[0]:
                    best = (t, f["filename"], f["sha256"])
    if not best:
        raise BuildError(f"go.dev has no linux/amd64 archive for go{want}")
    return best[1], best[2]


def http_get(url, timeout=120):
    with urllib.request.urlopen(url, timeout=timeout) as r:     # noqa: S310 (https URLs from this file)
        return r.read()


def install_go(cache, want):
    """Download and unpack the official tarball into cache/go<ver>; returns the path of its `go`. Reuses an earlier one."""
    releases = json.loads(http_get(GO_JSON))
    name, sha = pick_release(releases, want)
    dest = os.path.join(cache, name[:-len(".linux-amd64.tar.gz")])
    gobin = os.path.join(dest, "go", "bin", "go")
    if os.path.exists(gobin):
        return gobin
    data = http_get(GO_TGZ.format(name=name), timeout=600)
    if hashlib.sha256(data).hexdigest() != sha:
        raise BuildError(f"{name}: sha256 differs from go.dev's list")
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        safe_extract(tf, dest)
    return gobin


# ------------------------------------------------------------------- tarballs
def safe_extract(tf, dest):
    """Extract files, directories and links that stay inside dest (a download is untrusted)."""
    root = os.path.realpath(dest)
    for m in tf.getmembers():
        target = os.path.realpath(os.path.join(root, m.name))
        if target != root and not target.startswith(root + os.sep):
            raise BuildError(f"tarball member outside the target: {m.name}")
        if m.islnk() or m.issym():
            link = os.path.realpath(os.path.join(os.path.dirname(target), m.linkname)) if m.issym() else \
                os.path.realpath(os.path.join(root, m.linkname))
            if not link.startswith(root + os.sep) and link != root:
                raise BuildError(f"tarball link outside the target: {m.name}")
        elif not (m.isfile() or m.isdir()):
            raise BuildError(f"tarball member of an odd type: {m.name}")
    tf.extractall(root)


def make_tarball(out, bindir, names, version, commit, units=()):
    """FILE.tgz with bin/<name> (mode 0755), VERSION and COMMIT. Only the names given and present are packed; returns them."""
    present = [n for n in names if os.path.isfile(os.path.join(bindir, n))]
    if not present:
        raise BuildError(f"no binaries in {bindir}")
    tmp = out + ".part"
    with tarfile.open(tmp, "w:gz") as tf:
        for n in present:
            ti = tf.gettarinfo(os.path.join(bindir, n), arcname=f"bin/{n}")
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname, ti.mtime = 0o755, 0, 0, "", "", 0
            with open(os.path.join(bindir, n), "rb") as fh:
                tf.addfile(ti, fh)
        for u in units:                                          # packaging files the rig blocks install: unit/<name> (S-9)
            ti = tf.gettarinfo(u, arcname=f"unit/{os.path.basename(u)}")
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname, ti.mtime = 0o644, 0, 0, "", "", 0
            with open(u, "rb") as fh:
                tf.addfile(ti, fh)
        for fname, text in (("VERSION", version), ("COMMIT", commit)):
            data = (text + "\n").encode()
            ti = tarfile.TarInfo(fname)
            ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
            tf.addfile(ti, io.BytesIO(data))
    os.replace(tmp, out)
    return present


# ---------------------------------------------------------------------- build
def redact(text, secret):
    return text.replace(secret, "***") if secret else text


def run(cmd, cwd=None, env=None, timeout=1800, secret=None):
    cp = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if cp.returncode:
        out = redact(((cp.stdout or "") + (cp.stderr or "")).strip()[-1500:], secret)
        raise BuildError(f"{' '.join(cmd[:3])} failed (rc {cp.returncode}): {out}")
    return (cp.stdout or "").strip()


def git_env(token):
    """Environment for git: with a token, an Authorization header via GIT_CONFIG_* (not argv, not in the URL); never a prompt."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    if token:
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader", GIT_CONFIG_VALUE_0=f"Authorization: token {token}")
    return env


def clone(repo, ref, src, token=None):
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(os.path.dirname(src), exist_ok=True)
    run(["git", "clone", "--quiet", "--", repo, src], env=git_env(token), timeout=600, secret=token)
    for cand in (ref, f"origin/{ref}", f"refs/tags/{ref}"):
        cp = subprocess.run(["git", "rev-parse", "--verify", "--quiet", cand + "^{commit}"], cwd=src, capture_output=True, text=True)
        if cp.returncode == 0:
            run(["git", "checkout", "--quiet", "--detach", cp.stdout.strip()], cwd=src)
            return run(["git", "rev-parse", "HEAD"], cwd=src)
    raise BuildError(f"ref {ref} not found in {repo}")


def zig_version_ok(ver):
    """The hook is written for Zig 0.17.x and nothing else (hook/kea-leaselink/build.zig checks the same at compile time)."""
    return ver.startswith("0.17.")


def ensure_zig():
    """The path of `zig`: on PATH, else installed with pacman (the rig's Arch hosts; sudo when not root). BuildError when there is none."""
    zig = shutil.which("zig")
    if zig:
        ver = subprocess.run([zig, "version"], capture_output=True, text=True).stdout.strip()
        if not zig_version_ok(ver):
            raise BuildError(f"zig {ver or '?'} is installed but the Kea hook needs Zig 0.17.x (owner, 2026-11-14)")
        return zig
    print("dmzd_build: zig is missing: pacman -S --needed zig", flush=True)
    pre = [] if os.geteuid() == 0 else ["sudo", "-n"]
    run(pre + ["pacman", "-S", "--noconfirm", "--needed", "zig"], timeout=900)
    zig = shutil.which("zig")
    if not zig:
        raise BuildError("zig is not installed and pacman did not provide it: the Kea hook cannot be built")
    return zig


def build_hook(src, binout, env, cache):
    """zig build -Doptimize=ReleaseSafe in hook/kea-leaselink; the binary is copied to binout/kea-leaselink. Any failure is a BuildError."""
    zig = ensure_zig()
    prefix = os.path.join(cache, "hook-out")
    shutil.rmtree(prefix, ignore_errors=True)
    zenv = dict(env, ZIG_GLOBAL_CACHE_DIR=os.path.join(cache, "zig-global"), ZIG_LOCAL_CACHE_DIR=os.path.join(cache, "zig-local"))
    print("dmzd_build: zig build hook/kea-leaselink", flush=True)
    try:
        run([zig, "build", "-Doptimize=ReleaseSafe", "--prefix", prefix], cwd=os.path.join(src, "hook", "kea-leaselink"), env=zenv, timeout=1800)
    except BuildError as e:
        raise BuildError(f"the Kea hook did not build (there is no fallback): {e}") from e
    built = os.path.join(prefix, "bin", HOOK)
    if not os.path.isfile(built):
        raise BuildError(f"zig build left no {built}")
    shutil.copyfile(built, os.path.join(binout, HOOK))


def build(ref, out, repo=REPO, go_version=None, cache=None):
    check_ref(ref)
    check_repo(repo)
    check_go_version(go_version)
    cache = cache or os.path.join(STATE, "dmzd-cache")
    os.makedirs(cache, exist_ok=True)
    src = os.path.join(cache, "src")
    commit = clone(repo, ref, src, os.environ.get("DMZD_CLONE_TOKEN"))
    with open(os.path.join(src, "go.mod")) as fh:
        want = wanted_go(fh.read(), go_version)
    go = shutil.which("go")
    if not go_is_enough(installed_go_version(go or "go"), want):
        print(f"dmzd_build: go {installed_go_version(go or 'go')} on PATH is older than go{want}: downloading", flush=True)
        go = install_go(cache, want)
    with open(os.path.join(src, "internal", "version", "version.go")) as fh:
        version = parse_version_go(fh.read())
    binout = os.path.join(cache, "bin")
    shutil.rmtree(binout, ignore_errors=True)
    os.makedirs(binout)
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOCACHE=os.path.join(cache, "gocache"),
               GOPATH=os.path.join(cache, "gopath"), GOFLAGS="-mod=readonly",
               PATH=os.path.dirname(go) + os.pathsep + os.environ.get("PATH", os.defpath))
    names = [n for n in CMDS if os.path.isdir(os.path.join(src, "cmd", n))]
    for n in names:
        print(f"dmzd_build: go build ./cmd/{n}", flush=True)
        run([go, "build", "-trimpath", "-ldflags", ldflags(version, commit[:12]), "-o", os.path.join(binout, n), f"./cmd/{n}"], cwd=src, env=env)
    # the Terraform provider (its own module under terraform/) rides in the same tarball for the Terraform rig blocks; a build failure is a warning,
    # it must never stop the dmzd binaries the rest of the rig needs
    if os.path.isfile(os.path.join(src, "terraform", "go.mod")):
        try:
            print("dmzd_build: go build terraform-provider-dmz", flush=True)
            run([go, "build", "-trimpath", "-o", os.path.join(binout, "terraform-provider-dmz"), "./cmd/terraform-provider-dmz"], cwd=os.path.join(src, "terraform"),
                env=dict(env, GOFLAGS="-mod=mod"))
            names.append("terraform-provider-dmz")
        except Exception as e:  # noqa: BLE001
            print(f"dmzd_build: WARNING: the provider was not built: {e}", flush=True)
    # irtt (tests/rig/irttflow.py): one static binary, built from its pinned version; a failure is a warning, the probes SKIP without it
    try:
        print(f"dmzd_build: go install irtt {IRTT_VERSION}", flush=True)
        run([go, "install", "-trimpath", f"{IRTT}@{IRTT_VERSION}"], cwd=cache, env=dict(env, GOFLAGS="", GOBIN=binout))
        names.append("irtt")
    except Exception as e:  # noqa: BLE001
        print(f"dmzd_build: WARNING: irtt was not built: {e}", flush=True)
    # the Kea hook (Zig, R-DNSN-13): Kea's run_script entry starts /usr/share/kea/scripts/kea-leaselink directly and nothing falls back, so a hook that does not build
    # FAILS the build (Q-DNS-10, owner 2026-11-14); a ref from before the hook existed has no hook/ directory and builds as before
    if os.path.isdir(os.path.join(src, "hook", "kea-leaselink")):
        build_hook(src, binout, env, cache)
        names.append(HOOK)
    units = [p for p in (os.path.join(src, "packaging", "arch", "dmzd.service"),) if os.path.isfile(p)]
    packed = make_tarball(out, binout, names, f"{version}+{commit[:12]}", commit, units)
    print(f"dmzd_build: {out}: {', '.join(packed)}; version {version}+{commit[:12]}, commit {commit}", flush=True)
    return 0


# ---------------------------------------------------------------------- fetch
def download(url, tries=5, timeout=60, pause=5):
    last = None
    for i in range(tries):
        try:
            return http_get(url, timeout=timeout)
        except Exception as ex:                                         # noqa: BLE001
            last = ex
            print(f"dmzd_build: fetch {url}: {type(ex).__name__}: {ex} (try {i + 1}/{tries})", flush=True)
            time.sleep(pause)
    raise BuildError(f"cannot download {url}: {last}")


def unpack_and_install(data, out, bin_dir="/usr/bin", hook_dir=None):
    """Unpack the tarball into out (out/bin/..., out/VERSION, out/COMMIT) and copy the binaries to bin_dir with mode 0755; the Kea hook goes to hook_dir
    (default: share/kea/scripts beside bin_dir, /usr/share/kea/scripts for /usr/bin)."""
    hook_dir = hook_dir or os.path.join(os.path.dirname(bin_dir.rstrip("/")), HOOK_DIR_REL)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        safe_extract(tf, out)
    names = sorted(os.listdir(os.path.join(out, "bin")))
    if not names:
        raise BuildError("the tarball holds no binaries")
    for n in names:
        src = os.path.join(out, "bin", n)
        os.chmod(src, 0o755)
        dest = hook_dir if n == HOOK else bin_dir
        os.makedirs(dest, exist_ok=True)
        tmp = os.path.join(dest, f".{n}.new")
        shutil.copyfile(src, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, os.path.join(dest, n))           # replaces a running binary safely
    meta = []
    for f in ("VERSION", "COMMIT"):
        with open(os.path.join(out, f)) as fh:
            meta.append(fh.read().strip())
    return names, meta[0], meta[1]


def fetch(url, out, bin_dir="/usr/bin", hook_dir=None):
    if not re.match(r"^(https?|file)://[A-Za-z0-9._:/-]+$", url):
        raise BuildError(f"url {url!r}: odd characters")
    names, version, commit = unpack_and_install(download(url), out, bin_dir, hook_dir)
    print(f"dmzd_build: installed {', '.join(names)} to {bin_dir}; version {version}, commit {commit}", flush=True)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--ref", default="master")
    b.add_argument("--out", required=True)
    b.add_argument("--repo", default=os.environ.get("DMZD_REPO") or REPO)
    b.add_argument("--go-version", default=os.environ.get("DMZD_GO_VERSION") or None)
    b.add_argument("--cache")
    f = sub.add_parser("fetch")
    f.add_argument("--url", required=True)
    f.add_argument("--out", required=True)
    f.add_argument("--bin-dir", default="/usr/bin")
    f.add_argument("--hook-dir", default=None, help="where kea-leaselink goes (default /usr/share/kea/scripts beside --bin-dir)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "build":
            return build(a.ref, a.out, a.repo, a.go_version, a.cache)
        return fetch(a.url, a.out, a.bin_dir, a.hook_dir)
    except (BuildError, OSError, tarfile.TarError, subprocess.TimeoutExpired) as ex:
        print(f"dmzd_build: FAILED: {ex}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
