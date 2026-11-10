# Bug reports

Defects found in the formula while building dmzd (the Go rebuild, `../dmzd`). One file per defect: `report-NN.md`, numbered in the order found.
The same files, byte for byte, live in `../dmzd/bug_reports/` so that the two repositories stay in step; change one, change the other.

A defect is fixed **in the formula first**, with its own test and, where output changes, a golden change (dmzd Q-PAR-1, Q-SCOPE-2); dmzd then
syncs `reference/`. Until then dmzd reproduces the pinned behaviour, or handles the input safely where the formula crashes, and says which in
its report.

Each report has: Status, Found, Area, Requirements, What happens, Expected, Reproduction, Where in the code, Fix and test, dmzd meanwhile,
Related decisions.

| Report | Title | Status |
|---|---|---|
| [report-01](report-01.md) | Numbers and booleans accepted in string fields reach the output with their YAML type | fixed |
| [report-02](report-02.md) | `wan.dns` (and similar iterated keys) given as a number or boolean crashes `validate` | fixed |
| [report-03](report-03.md) | `firewall.wan_to_local: null` and `lan_to_local: null` validate, then `resolve` crashes | fixed |
| [report-04](report-04.md) | The peer's lease env is sourced as root shell on the active node | fixed (rig proof pending) |
| [report-05](report-05.md) | The guard sync MAC can be reflected | fixed (rig proof pending) |
| [report-06](report-06.md) | The apply is not serialised and its state is not durable | fixed in steps; the socket path waits for Q-APPLY-10 (rig proof pending) |
