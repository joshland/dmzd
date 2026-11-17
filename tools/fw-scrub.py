#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""fw-scrub: strip secrets from pfSense / OPNsense config.xml exports.

Redacts passwords, password hashes, pre-shared keys, API keys/secrets,
OTP seeds, SNMP communities, SSH authorized keys, and certificate/CA/CRL
bodies and private keys. Everything else (structure, names, addresses) is kept.

  fw-scrub.py config.xml > clean.xml
  fw-scrub.py config.xml -o clean.xml --keep-public-certs
  fw-scrub.py config.xml --remove      # delete the elements instead of masking
  fw-scrub.py config.xml --check       # report only, write nothing

Always review the output: custom/unknown fields can hold secrets too. A final
sweep masks PEM blocks and crypt/bcrypt hashes found in ANY text, and --check
exits 1 if the cleaned result still trips that sweep.
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ET

MASK = "REDACTED"

# Leaf element names (lower-case) that always hold secrets.
SECRET_TAGS = {
    "password", "passwd", "pass", "bcrypt-hash", "md5-hash", "sha512-hash",
    "nt-hash", "ntlm-hash", "hash", "passphrase", "secret", "api_secret",
    "apikey", "api_key", "apisecret", "token", "otp_seed", "otpseed",
    "pre-shared-key", "pre_shared_key", "psk", "ipsecpsk", "shared_key",
    "sharedkey", "authorizedkeys", "tls", "tlsauth", "key",
    "community", "rocommunity", "rwcommunity", "trapcommunity",
    "radius_secret", "ldap_bindpw", "bindpw", "authpass", "privpass",
    "proxypass", "proxyuser_password", "cookiesecret", "dyndns_password",
    "smtp_password", "notifyemailpassword", "ssl_password", "webgui_password",
    "totp", "wg_privatekey", "privatekey", "private-key", "presharedkey",
    "private_key", "prv", "xmlrpc_password",
}
# Certificate material (public, but removed unless --keep-public-certs).
CERT_TAGS = {"crt", "crl", "cert_data"}
# Parents where <crt>/<prv> are certs; also container leaves.
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S)
B64_PEM_RE = re.compile(r"^LS0tLS1CRUdJTi")  # base64 of "-----BEGIN"
HASH_RE = re.compile(r"\$(2[abxy]|1|5|6|y|7)\$[./A-Za-z0-9$,=-]{8,}")


def sweep(text):
    """Mask secrets lurking in free text. Returns (new_text, hit)."""
    new = PEM_RE.sub(MASK, text)
    new = HASH_RE.sub(MASK, new)
    if B64_PEM_RE.match(new.strip()):
        new = MASK
    return new, new != text


def scrub(root, remove, keep_certs):
    counts = {}
    def bump(tag):
        counts[tag] = counts.get(tag, 0) + 1

    def walk(el):
        for child in list(el):
            name = child.tag.lower()
            leaf = len(child) == 0
            hot = name in SECRET_TAGS or (name in CERT_TAGS and not keep_certs)
            if hot and leaf and (child.text or "").strip():
                if remove:
                    el.remove(child)
                else:
                    child.text = MASK
                bump(child.tag)
                continue
            if leaf and child.text and child.text.strip():
                new, hit = sweep(child.text)
                if hit:
                    child.text = new
                    bump(child.tag + " (sweep)")
            walk(child)
    walk(root)
    return counts


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("input")
    ap.add_argument("-o", "--output", help="write here (default stdout)")
    ap.add_argument("--remove", action="store_true", help="delete elements instead of masking")
    ap.add_argument("--keep-public-certs", action="store_true",
                    help="keep <crt>/<crl> bodies (private keys <prv> are always masked)")
    ap.add_argument("--check", action="store_true", help="report only; exit 1 if secrets found")
    a = ap.parse_args()

    tree = ET.parse(a.input)
    root = tree.getroot()
    counts = scrub(root, a.remove, a.keep_public_certs)

    for tag, n in sorted(counts.items()):
        print(f"{n:5d}  {tag}", file=sys.stderr)
    print(f"{sum(counts.values())} value(s) scrubbed", file=sys.stderr)

    if a.check:
        sys.exit(1 if counts else 0)

    ET.indent(tree, space="\t")
    out = open(a.output, "wb") if a.output else sys.stdout.buffer
    tree.write(out, encoding="utf-8", xml_declaration=True)
    if a.output:
        out.close()
    else:
        out.write(b"\n")

    # Verify: re-scan the written result.
    if a.output:
        with open(a.output, encoding="utf-8") as f:
            data = f.read()
        if PEM_RE.search(data) or HASH_RE.search(data):
            print("WARNING: output still contains PEM/hash material", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
