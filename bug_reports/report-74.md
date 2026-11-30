# report-74: `ha add` refuses a second box that already holds its own planned LAN address

- **Status:** fixed in 2.0.30 (field proof pending)
- **Found:** 2026-11-29, field (the owner's `dmzctl ha add` on 2.0.29, after report-73)
- **Area:** CLI (`ha add`)
- **Requirements:** R-CLI-78 (match the NICs by the wire and check the network)
- **Severity:** medium. `ha add` stops before the last question and changes nothing, but a second box set up the natural way (given its planned LAN
  address, then reached over ssh at that address) can never be added.

## What happens

The admin gives the second box its planned LAN address (L.7 in report-73's names) and runs `ha add` against that address. The wire match passes for
WAN, LAN and HA, then the network check fails:

    FAIL the second box's planned LAN address L.7 answers on the LAN: something else uses it
    dmzctl: the network is not ready (FAIL above)

The only box that answers is the second box itself.

## Expected

The check is there to find *another* holder of the address. A reply from one of the second box's own NICs (read in step 2) means the address is
already where it will be: pass, and say so. A reply from any other MAC still fails, now naming that MAC.

## Reproduction

Give the second box its planned LAN address on its LAN NIC, then run `dmzctl ha add <login>@<that address>`.

## Where in the code

`internal/ctl/haadd/add.go`, `netChecks`: it ran `arping -D -q` and failed on exit status 1 (any reply), without reading which MAC answered.

## Fix and test

`netChecks` runs `arping -D` without `-q`. `lanAddrLine` reads the MACs that answered (`addrwatch.ReplyMACs`, the parser R-ALERT-11's probe already
used) and compares them with the second box's NICs. Only the second box answers: pass, naming the NIC. Any other MAC answers: fail, naming it.
Test: `TestNetCheck_RCLI78_SecondBoxMayHoldItsOwnAddress`. The free, other-box, both, wrong-address and arping-error cases keep their results.

## Related decisions

None. R-CLI-78 now says that a reply from the second box itself does not count.
