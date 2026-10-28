# Arch package

`PKGBUILD` builds the dmzd programs from the checkout it sits in and installs them to `/usr/bin` (spec 12 R-APPLY-44, Q-APPLY-7: this package
replaces the formula's "tools" step). The version comes from `internal/version/version.go`.

    cd packaging/arch && makepkg -si        # build, run the tests, install
    makepkg --printsrcinfo > .SRCINFO       # for an AUR or a repo upload

Programs: `dmzd`, `dmzctl`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmz-witness` (the ones that exist in `cmd/`). The units the plan
renders (`dmz-vpn@.service`, `dmz-ha-guard.service`, `dmz-he-update.service`) call `/usr/bin/dmz-vpn`, `/usr/bin/dmz-ha-guard` and
`/usr/bin/dmzctl`. There is no `dmzd.service` yet: the daemon arrives with the API (PLAN.md, after parity).

`makepkg` is not run in CI (there is none yet); `go build` of the same commands is covered by `make build`.

Other distributions: see [../README.md](../README.md).
