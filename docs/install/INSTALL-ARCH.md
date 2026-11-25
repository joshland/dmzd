# Installing dmzd on Arch, with signature checking

pacman checks a signature on every package and on the repository database. This page sets an Arch box up to accept dmzd packages with `SigLevel = Required`,
which is the default. Background and the key model: [signing/README.md](../ci/signing/README.md).

**The packages alone configure nothing.** After step 2 the box still runs its old network; dmzd takes it over only when you run
`sudo dmzctl takeover` (one box, [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md)) or `sudo dmzctl bootstrap` (a box with your own `gateway.yml`, and every node of an HA pair):
[INSTALL.md section 3](INSTALL.md#3-set-the-box-up-dmzctl-takeover-or-dmzctl-bootstrap).

Verified 2026-11-19 against the live testing channel (a download with the shipped keys, `SigLevel = Required DatabaseRequired`: database and package accepted).

## What signs what

| File | Signed by | Where the signature comes from |
|---|---|---|
| packages and `*.db` in the **Arch registry** | Forgejo's repository key `22D333108EE6BE1EA7A4A4214480564A7CB251A9` | Forgejo creates it; the `.sig` is served next to the file. You cannot upload your own `.sig` there (HTTP 400) |
| files on a **release page** (`/releases/download/...`) | nobody, until the owner signs the draft | `SHA256SUMS.asc`, made on the owner's laptop with the release key ([the flow below](#signing-a-release-owner)) |

`pacman -U <url>` fetches `<url>.sig` too. A release-page URL has no `.sig`, so it returns 404. Install from the registry (below), or download from the release
page and verify `SHA256SUMS.asc` first.

## 1. Trust Forgejo's key (once per machine)

The first install cannot use `dmzd-keyring`: that package is signed by this same key. Add the key by hand, once:

    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9

Do not answer `y` to "Import PGP key ...?" instead: pacman looks the key up on keyservers, which do not have it (`could not be looked up remotely`).

## 2. Add the repository

Append to `/etc/pacman.conf` (testing channel today; the stable group is empty until a stable release is uploaded):

    [dmzd-testing]
    Server = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64

Keep the default `SigLevel` (do not add `Optional` or `TrustAll`). The same as one command, safe to run again:

    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf

Then:

    sudo pacman -Sy dmzd-all                   # the whole box: dmzd, dmzd-tools, dmzd-features, dmzd-webbs, dmzd-keyring

`dmzd-keyring` carries our master key and the certified registry and CI keys. Its install script runs `pacman-key --populate dmzd`, after which the manual
`--lsign-key` of step 1 is no longer how trust works: the master's certificate is.

### Next: hand the box to dmzd

At the console of the box (not only over ssh: the NICs are renamed):

    sudo dmzctl journal on                     # every dmzd command is recorded, so a failure can be read back
    sudo dmzctl takeover                       # one box: then configure in the browser (FIELD-RUNBOOK.md)
    sudo dmzctl bootstrap                      # or: a box with your own gateway.yml, or the primary of an HA pair
    sudo dmzctl bootstrap --join dmzpair1.…    # the secondary of an HA pair, with the token the primary printed

Then `sudo dmzctl host confirm` within 10 minutes. Every step, the pair procedure and what to do when a step stops: [INSTALL.md section 3](INSTALL.md#3-set-the-box-up-dmzctl-takeover-or-dmzctl-bootstrap).

## 3. Install one package by URL

    sudo pacman -U https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64/dmzd-webbs-1.40.43-0.633-x86_64.pkg.tar.zst

Works once step 1 is done (pacman downloads the package and its `.sig`).

## Check a signature by hand

    B=https://git.ashbyte.com/api/packages/Firewallers/arch
    export GNUPGHOME=$(mktemp -d)
    curl -fsSO $B/repository.key && gpg --import repository.key
    curl -fsSO $B/dmzd-testing/x86_64/dmzd-keyring-20261119-1-any.pkg.tar.zst{,.sig}
    gpg --verify dmzd-keyring-20261119-1-any.pkg.tar.zst.sig dmzd-keyring-20261119-1-any.pkg.tar.zst
    gpg --list-packets dmzd-keyring-20261119-1-any.pkg.tar.zst.sig

"Good signature" with the warning "not certified" is expected in a bare keyring.

## Signing a release (owner)

Stable trust does not rest on Forgejo. The owner signs the draft's `SHA256SUMS` with the release key, and `publish.yml` refuses a release without it.

1. A tag builds a draft release with the packages and `SHA256SUMS`. Wait until the run is green.
2. On the laptop that holds the release subkey:

       export DMZD_RELEASE_FPR=<master fingerprint>       # E9FF47BC0B1C2A699DC179B866880E418BC31AE3
       export DMZD_SIGN_KEY=<release subkey fingerprint>  # in fingerprints.txt from the key ceremony
       export DMZD_RELEASE_TOKEN=<Forgejo token, write:repository>
       packaging/ci/sign-release.sh vX.Y.Z

   It downloads the draft, checks every file against `SHA256SUMS`, lists what it will sign and asks. Then it writes a `.sig` per package, rewrites
   `SHA256SUMS` over everything, signs it (`SHA256SUMS.asc`), runs the same check as CI and attaches the results to the draft.
3. Review the draft, press Publish.

A user verifies a downloaded release:

    gpg --import packaging/keys/dmzd-keyring.asc          # compare the master fingerprint with the one you published
    gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS

A `webbs-vX.Y.Z` draft (out-of-cycle dmzd-webbs release, R-WEB-27) is signed the same way: `packaging/ci/sign-release.sh webbs-vX.Y.Z`. Publishing it runs `publish.yml`,
which checks the same signatures and then uploads only the `dmzd-webbs` package (the `-1` build) to the stable Arch group `dmzd` (no generic upload).
A full release's publish fills the same stable group with all its packages.

## What is verified, and how

- `tests/signing_negative.sh` (run by `make check` through `tests/test_signing_negative.py`; skipped without pacman, gpg or user namespaces): in a throwaway
  pacman root (no root needed: `unshare -r`, scratch db, cache and gpg dir) with `SigLevel = Required`, a package signed by an untrusted key, an unsigned
  one and a tampered one are rejected; a package signed by a key certified by the master installs only after `pacman-key --populate` has run with the
  master as `MASTER:5:`; with the master at ownertrust 4 it is refused. The real `packaging/keys` files, populated the way the `dmzd-keyring` install script
  does (`pacman-key --populate dmzd`), make `22D333108EE6BE1EA7A4A4214480564A7CB251A9` fully valid without it being in `dmzd-trusted`.
- Not verified there: that Forgejo's live registry still serves that key; use "Check a signature by hand" above.
- `tests/test_sign_release.py` signs a draft directory offline with a throwaway key for `vX.Y.Z` and `webbs-vX.Y.Z` tags and refuses other tags;
  `tests/test_ci_workflows.py` checks the webbs upload goes to the stable group only, against a fake Forgejo. Nothing was run against the live registry.
