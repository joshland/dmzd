# report-126: on Fedora `dmzctl vpn status` and the IPsec metrics find no charon: its socket is /run/strongswan/charon.vici

**Status:** fixed in 2.1.71; proven by rig-fed pair run 1579 (FP.TUN.status: the status reads the tunnel from charon on Fedora, dmzd_t enforcing)
**Found:** 2026-12-10, rig-fed pair run 1564 (feature ipsec, Fedora 45), check FP.TUN.status
**Area:** internal/vici, internal/ctl/vpn, internal/metrics
**Requirements:** R-IPSEC-16, R-IPSEC-17
**Severity:** medium: the tunnel works; on Fedora its status row says "n/a (charon not reachable)" and the IPsec metrics say down

## What happens

dmzd reads the SAs over VICI at `/run/charon.vici`, charon's default and Arch's. Fedora builds strongSwan with its files under `strongswan/`
and charon listens at `/run/strongswan/charon.vici`. On the MASTER of the rig-fed pair, with the IKE SA up and pings crossing the tunnel:
`ipsec  fisp  10.77.9.173  n/a (charon not reachable: dial unix /run/charon.vici: connect: no such file or directory)`.

## Expected

The status and the metrics read the charon that runs, on either distribution.

## Fix and test

`vici.Find` takes the first of `/run/charon.vici` and `/run/strongswan/charon.vici` that exists (the default when neither does); status and
metrics use it. Test: TestFind_RIPSEC16_Report126_FedorasSocket (the Fedora case fails on the old code, which always used the default). Rig:
FP.TUN.status of tests/rig/fed_pair.py.

## Related decisions

Q-FED-1 (the distribution table).
