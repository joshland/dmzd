#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The Hurricane Electric values and the update password of the rig (docs/ci/RIG-NETWORK.md, "HE"). Stdlib only.

Why not /etc/dmz: the rollback script of tests/rig/suitelib.py (ROLLBACK_SH) runs `rm -rf /etc/dmz` at the end of every phase and from the dead-man timer, so a password
placed at /etc/dmz/he/update.secret is gone after the first clean-up (the files the owner placed there disappeared; found 2026-11-17). The store is therefore
SECRETS_DIR, next to the rig's own state, which the rollback keeps:

    /var/lib/dmz-rig/secrets/he.json            DMZ_RIG_HE: tunnel 1, a JSON object with the keys of tests/rig/he.json (not secret, but not for a public repository)
    /var/lib/dmz-rig/secrets/he-sa.json         DMZ_RIG_HE_SA: tunnel 2 (rig-sa), the same keys plus tunnel_id, username, update_url
    /var/lib/dmz-rig/secrets/he-update.secret      tunnel 1's update password, one line (the tunnel's "Update Key" at tunnelbroker.net)
    /var/lib/dmz-rig/secrets/he-sa-update.secret   tunnel 2's update password (a tunnel's key is never used for the other)

All three: owner root, mode 0600, the directory 0700. A Forgejo variable of the same name as above still wins (the environment first, then the file). Before the
first apply of a phase that uses a tunnel, install_update_secret(tunnel=...) copies that tunnel's password to /etc/dmz/he/update.secret (0600), where dmzd reads it
(wan.ipv6.tunnel.update.password_file); the rollback then removes the copy and keeps the original.
"""
import json
import os
import stat
import sys

SECRETS_DIR = "/var/lib/dmz-rig/secrets"
# tunnel -> (the Forgejo secret / environment variable, the file in the store). Tunnel 1 is DMZ_RIG_HE (rig 1), tunnel 2 is DMZ_RIG_HE_SA (rig SA).
# Phase M on sa-a and sa-b consumes tunnel 2's key today; no rig phase configures a real broker update on tunnel 1 yet (rig 1 updates a stub), so tunnel 1's key
# is stored and ready for the day one does: install_update_secret(tunnel="he").
TUNNELS = {"he": ("DMZ_RIG_HE_UPDATE_KEY", "he-update.secret"),
           "he_sa": ("DMZ_RIG_HE_SA_UPDATE_KEY", "he-sa-update.secret")}
UPDATE_SECRET_DEST = "/etc/dmz/he/update.secret"
DOC_PREFIXES = ("198.51.100.", "203.0.113.", "192.0.2.", "2001:db8")     # RFC 5737 and RFC 3849: the documentation addresses of tests/rig/he.json


class SecretError(Exception):
    pass


def _check_mode(path, what):
    st = os.stat(path)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SecretError(f"{what} {path} has mode {stat.S_IMODE(st.st_mode):04o}; it must be 0600 (nobody else may read it)")


def load_values(env_name, filename, environ=None, root=SECRETS_DIR):
    """The JSON object for a tunnel: the environment variable when it is set and not empty, else root/filename when it exists, else {}."""
    environ = os.environ if environ is None else environ
    text = environ.get(env_name) or ""
    if text.strip():
        return _object(text, f"the Forgejo secret or variable {env_name}")
    path = os.path.join(root, filename)
    if os.path.exists(path):
        _check_mode(path, "the HE values file")
        with open(path) as fh:
            return _object(fh.read(), f"the file {path}")
    return {}


def _object(text, source):
    """A JSON object from text; the error names the source and the parser's position, never the text (it may hold a secret)."""
    try:
        val = json.loads(text)
    except ValueError as ex:
        starts = "starts" if text.lstrip().startswith("{") else "does not start"
        raise SecretError(f"{source} is not valid JSON ({ex}; {len(text)} characters, {starts} with '{{'): it must be one JSON object such as {{\"tunnel_id\": 1, ...}}") from None
    if not isinstance(val, dict):
        raise SecretError(f"{source} is not a JSON object (it is a {type(val).__name__})")
    return val


def load_values_soft(env_name, filename, environ=None, root=SECRETS_DIR):
    """load_values for the modules that build the node configs at import time: a bad file is reported on stderr and ignored (the placeholders stay, and `he: on` then
    fails loudly in judge()); it never stops a phase that does not use Hurricane Electric."""
    try:
        return load_values(env_name, filename, environ=environ, root=root)
    except (SecretError, ValueError, OSError) as ex:
        print(f"hesecrets: {env_name}/{filename} ignored: {ex}", file=sys.stderr)
        return {}


def is_placeholder(values):
    """True when any address-like value is one of the documentation addresses (the repository's he.json, not the owner's tunnel)."""
    return any(isinstance(v, str) and v.startswith(DOC_PREFIXES) for v in (values or {}).values())


def install_update_secret(tunnel, dest=UPDATE_SECRET_DEST, root=SECRETS_DIR, environ=None):
    """Put a tunnel's broker password where dmzd reads it: from its Forgejo secret (TUNNELS[tunnel][0]) when that is set, else from its store file. `tunnel` is "he"
    or "he_sa" (KeyError otherwise); one tunnel's key is never used for the other. Returns (ok, detail); the password is never in the detail."""
    env_name, filename = TUNNELS[tunnel]
    environ = os.environ if environ is None else environ
    src = os.path.join(root, filename)
    first = ((environ.get(env_name) or "").strip().splitlines() or [""])[0].strip()
    where = f"the Forgejo secret {env_name}"
    if not first:
        where = src
        if not os.path.exists(src):
            return False, f"the update password is missing: set the Forgejo secret {env_name}, or put the tunnel's update key in {src} (root, mode 0600, one line)"
        try:
            _check_mode(src, "the update password file")
        except SecretError as ex:
            return False, str(ex)
        with open(src) as fh:
            first = fh.readline().strip()
        if not first:
            return False, f"{src} is empty"
    d = os.path.dirname(dest)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(first + "\n")
    os.chmod(dest, 0o600)
    return True, f"the update password from {where} is installed at {dest} (mode 0600)"


# the keys a tunnel's JSON object must carry
NEED_HE = ("server_ipv4", "client_ipv4_public", "server_ipv6", "client_ipv6", "routed_64")
NEED_HE_SA = NEED_HE + ("tunnel_id", "username")      # update_url is optional: mesh.HE_SA carries the default broker URL


def check(environ=None, root=SECRETS_DIR):
    """The state of the four Hurricane Electric secrets, for a person to read before a run: (lines, number of problems). Values never appear; only whether each secret is
    set, a valid JSON object, complete and not the documentation placeholders, and whether each update key is set and one line without spaces."""
    environ = os.environ if environ is None else environ
    lines, bad = [], 0
    for name, fname, need in (("DMZ_RIG_HE", "he.json", NEED_HE), ("DMZ_RIG_HE_SA", "he-sa.json", NEED_HE_SA)):
        try:
            vals = load_values(name, fname, environ=environ, root=root)
        except SecretError as ex:
            lines.append(f"FAIL {ex}".replace("the Forgejo secret or variable ", ""))
            bad += 1
            continue
        if not vals:
            lines.append(f"FAIL {name} is not set (neither the Forgejo secret or variable nor {os.path.join(root, fname)})")
            bad += 1
            continue
        missing = [k for k in need if not vals.get(k)]
        if missing:
            lines.append(f"FAIL {name} is missing keys: {', '.join(missing)}")
            bad += 1
        if is_placeholder(vals):
            lines.append(f"FAIL {name} still holds a documentation placeholder value (198.51.100.x, 203.0.113.x, 2001:db8)")
            bad += 1
        if not missing and not is_placeholder(vals):
            lines.append(f"PASS {name} is a JSON object with all {len(need)} keys and no placeholder values")
    for tun, (env_name, fname) in TUNNELS.items():
        raw = (environ.get(env_name) or "").strip()
        if not raw and os.path.exists(os.path.join(root, fname)):
            lines.append(f"PASS {env_name} comes from the file {os.path.join(root, fname)}")
            continue
        if not raw:
            lines.append(f"FAIL {env_name} is not set")
            bad += 1
        elif len(raw.splitlines()) != 1 or any(c.isspace() for c in raw):
            lines.append(f"FAIL {env_name} must be one line without spaces ({len(raw)} characters, {len(raw.splitlines())} line(s))")
            bad += 1
        else:
            lines.append(f"PASS {env_name} is set (one line, {len(raw)} characters)")
    return lines, bad


def judge(values, he_on):
    """(word, detail): FAIL when `he: on` and the values are still the placeholders, INFO when he is off and they are, PASS when they are the owner's."""
    if is_placeholder(values):
        if he_on:
            return "FAIL", ("`he: on` but the tunnel values are the documentation placeholders of tests/rig/he.json: set the Forgejo variable (DMZ_RIG_HE or DMZ_RIG_HE_SA) "
                            f"or put the JSON in {SECRETS_DIR}/he.json or he-sa.json (root, mode 0600)")
        return "INFO", "the tunnel values are the documentation placeholders: the real Hurricane Electric tunnel is not exercised"
    return "PASS", "the tunnel values are not the documentation placeholders"


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["check"]:
        out, nbad = check()
        print("\n".join(out))
        print(f"SUMMARY he-secrets problems={nbad}")
        sys.exit(1 if nbad else 0)
    print("usage: hesecrets.py check", file=sys.stderr)
    sys.exit(2)
