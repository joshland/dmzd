# report-46: the first apply with DNS and lease names fails through the daemon (resolved holds port 53; check mode refuses a unit the apply installs)

- **Status:** fixed in 1.40.81 (local KVM proof: tests/vm/flow.py V9; rig proof pending)
- **Found:** 2026-11-22, the local KVM scenario V9 (a box like x762: BGP, relay subnets, `dns.register_leases`), after the takeover
- **Area:** apply
- **Requirements:** R-APPLY-39, R-APPLY-45, R-APPLY-32
- **Severity:** high: the full configuration of a field box with lease names cannot be applied the documented way (`dmzctl apply` through dmzd), and
  the error says only "a service did not start (see above)" with nothing above it

## What happens

1. **Port 53.** The dns component's handler flush (`restart dnsdist`) ran before step 9 freed port 53 from the systemd-resolved stub (R-APPLY-39).
   resolved is socket-activated and was running again, so dnsdist failed: `binding socket to 0.0.0.0:53: Address already in use`.
2. **Check mode.** `dmz-dnsnames.service` is a unit file the apply installs. In check mode it does not exist yet and `convergeOne` refused it ("Could
   not find the requested service"). The daemon's apply starts with that check, so every first apply with lease names failed through the daemon;
   `dmzctl apply --check` failed too.
3. The engine's per-service messages go to the daemon's output, not the client's: the client saw only "(see above)".

## Fix and test

1. Port 53 is freed before the dns component's flush (step 9 runs it again and finds nothing): TestFreePort53_RAPPLY39_BeforeDnsdistStarts.
2. In check mode a missing unit whose file the plan installs is reported as "would enable/start": TestCheck_RAPPLY45_AUnitThePlanInstallsIsNotMissing.
3. The error names each failed service and its error.

V9 passes on 1.40.81: BGP established, nested routes 10.60.1.0/24 and 10.60.2.0/24 installed and egressing, a lease through the relay, the client
resolves and reaches the internet, its name resolves on the firewall.
