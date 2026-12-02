# Packages

dmzd is packaged for Arch, Debian, Ubuntu, Fedora and CentOS Stream 9. Each build runs in a container, so nothing is installed on the build box.

| Path | What |
|---|---|
| `deps.tsv` | the one list of dependencies, by tier and distribution (renders `docs/dev/DEPENDENCIES.md` through `tools/gen-deps.py`) |
| `gen-metadata.py` | reads `deps.tsv`; writes the Debian `control` and `changelog` and the RPM `Requires` include files, so the lists cannot drift |
| `arch/` | `PKGBUILD`, the tmpfiles.d snippet (shared by all packages) |
| `debian/` | debhelper-compat 13 source package (`control.in` becomes `control` per distribution, `changelog` is generated) |
| `rpm/dmzd.spec` | the spec for Fedora and CentOS Stream 9 |
| `docker/` | one `Dockerfile.<distro>` per target; each installs the build tools and the official Go tarball (`--build-arg GO_VERSION=`; go.mod needs Go 1.27, newer than any distribution ships), builds, and leaves the packages in `/out` |
| `check-deps.sh` | asks the distribution's package manager whether every name in its `deps.tsv` column resolves |
| `build.sh` | builds one or all targets with docker (or podman) |
| `ci/` | the scripts the CI workflows call (`regress.sh`, `check-tag.sh`, `build-binaries.sh`, `release.sh`) |

## Package sets

- `dmzd-tools` (Q-PKG-4, option A): `dmzctl` and `dmz-mcp` in `/usr/bin`, the `dmzd-gateway` skill in `/usr/share/dmzd-tools/skills/dmzd-gateway`,
  README, `MCP.md` and LICENSE. No service and no root-only files; depends on `openssh` (Debian `openssh-client`, Fedora `openssh-clients`), not on `dmzd`,
  so it installs alone on the operator's workstation. Its post-install message prints the link command for the skill
  (`ln -s /usr/share/dmzd-tools/skills/dmzd-gateway ~/.claude/skills/`); nothing touches a home directory.
- `dmzd`: the daemon's programs (`dmzd`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`; those that exist in `cmd/`) in `/usr/bin`, the
  tmpfiles.d snippet, README and LICENSE, and the directories `/etc/dmz`, `/usr/lib/dmz/ha`, `/var/lib/dmz`. Depends on `dmzd-tools` and on the always-needed
  tier of `deps.tsv`; recommends the DHCP and DNS packages, suggests the HA, routing and VPN ones (Arch: optdepends). It does not ship `dmzctl` or `dmz-mcp`:
  two packages cannot own the same file.
  The units `dmzd.service` and `dmz-client-watch@.service` (the same files as Arch, from `arch/`) are installed in the system unit directory, not enabled; the
  scriptlets only run `systemctl daemon-reload` where systemd runs. `INSTALL.md`, `OBSERVABILITY.md` and the examples of `contrib/observability` (`/usr/share/dmzd/observability`) ship too.
- `dmzd-webbs` (R-WEB-27): the optional web bootstrap, `/usr/bin/dmzd-webbs` and the licence; suggests `sudo` (Arch: optdepends). Built after `make webbs-wasm`; a failure fails the build.
  `tests/test_packaging_parity.py` keeps the PKGBUILD, the spec and the Debian files in step (report-23).
- `dmzd-witness` (WITNESS-PLAN p1, R-SW-29): the lease witness alone, for a small box that is neither node (a Raspberry Pi, a VM). One static binary and `dmzd-witness.service` (the same file as the dmzd package's), nothing
  enabled, no dependency but systemd; it conflicts with `dmzd`, which ships the same binary. `packaging/ci/build-witness-pkgs.sh` cross-compiles it and writes `.deb` for amd64, arm64 and armhf and tarballs for amd64, arm64,
  armv7 and armv6; `packaging/arch/witness/PKGBUILD` is the Arch package (x86_64, aarch64, armv7h). `packaging/witness/witness.env.example` is the env file of the unit.
- `dmzd-features`: a meta package that depends on `dmzd` and on every feature tier, for a box that may run any mode.

The `dmzd-tools` list (openssh) is written by hand in `arch/PKGBUILD` and `debian/control.in`, and in `rpm/dmzd.spec`; it is not in `deps.tsv`, which
lists the daemon's tiers only.

The binaries are static (`CGO_ENABLED=0`) and carry the version from `internal/version/version.go` (`-X .../internal/version.Version`).

## Build one distribution

    make package-debian           # or packaging/build.sh debian   (arch, debian, ubuntu, fedora, centos, all)
    DOCKER=podman packaging/build.sh fedora

The packages land in `dist/<distro>/` (git-ignored). `make packages` builds all five.

## Verify the dependency names

Names suffixed `?` in `deps.tsv` are not verified yet. In a container of the distribution (needs network):

    docker run --rm --entrypoint sh dmzd-pkg-debian packaging/check-deps.sh

It prints `name  ok|MISSING` for every name of that distribution's column and always exits 0. Fix a wrong name in `deps.tsv`, drop its `?`, and run
`tools/gen-deps.py`. (CentOS: EPEL is enabled in its image; some names come from EPEL.)

## Open point: the apply engine

The apply engine installs feature packages only on Arch (R-APPLY-3). Other distributions are the open decision Q-PKG-1. These packages install the
binaries and the base dependencies; `dmzctl apply` refuses on other distributions until the engine learns apt and dnf.

## CI

`.forgejo/workflows/ci.yml` (regression on every push and pull request), `release.yml` (a `v*` tag builds every target and the static tarballs and leaves a DRAFT release) and
`publish.yml` (publishing the draft fills the Firewallers registries) run on the `docker` runner; the logic is in `ci/` (`regress.sh`, `check-tag.sh`, `build-binaries.sh`,
`release.sh`). See [docs/ci/CI.md](../docs/ci/CI.md), [docs/ci/RELEASING.md](../docs/ci/RELEASING.md) and [docs/ci/FORGEJO-SETUP.md](../docs/ci/FORGEJO-SETUP.md). The old skeleton `ci/release.yml` is gone.

## Tested

Metadata generation, the shell and Python syntax, and the go build lines are exercised without containers; the container builds, `dpkg-buildpackage` and
`rpmbuild` need someone who can run docker.
