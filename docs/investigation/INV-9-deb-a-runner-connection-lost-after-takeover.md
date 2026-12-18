# INV-9: an established connection of the node itself stalls for 15 minutes after a takeover that follows a rollback

- **Status:** open
- **First seen:** rig-deb-a run 1749 (2.1.97, stage1 right after proof's takeover and rollback, run 1748); journal read by run 1756
- **Promote to:** a bug report if conntrack shows the connection's packets as `invalid` after a takeover (counter or `conntrack -L` before and after)

Stage1's takeover and confirm succeeded (status `confirmed` at 07:27:17 local, networkd configured, route and addresses right), but the job's log
stopped at the dead-man line: the runner's connection to the forge (10.77.9.41 to 10.77.0.156:443, opened before the takeover) stopped carrying
data at 07:28 ("ReportLog error: deadline_exceeded") until TCP gave up at 07:42:51 ("read: connection timed out"); the runner's next connection
worked at once and took the following job at 07:45. New connections worked throughout (the takeover's own reach checks passed). Run 1736, a stage1 on
a node that had not just been rolled back, kept its job.

## Hypothesis

The takeover's rules drop `ct state invalid` and set `nf_conntrack_tcp_loose = 0`. Proof's rollback deleted dmzd's tables, so conntrack stopped
following the runner's connection while it went on; stage1 loaded tables again, and the connection's packets met a stale entry whose TCP window no
longer fits: `invalid`, dropped, and loose pickup is off. The takeover's adoption window (R-CLI-52 F8, table `inet dmz-adopt`, 8 s with loose pickup
on) adopts a connection without an entry, not one with a stale entry. In the field: an admin's ssh session survives a takeover and its rollback, and
dies on the retry.

Not shown yet: the bed run of 2026-12-16 (an idle HTTPS connection held across a takeover on deb6) kept its connection, but there conntrack had been
tracking with loose pickup off since the connection's SYN; it is not the rig's sequence.

## Run 1762: the same sequence, no stall

After the reset (run 1758, the rollback after a confirm: dmzd's tables gone while the runner's connection went on) and a probe, stage1 ran again (run 1762): takeover, confirm and every check passed and the log reached the forge; the journal (run 1763) has no runner warning after the takeover. The hypothesis above is weakened, not ruled out (the connection may have carried traffic in the adoption window this time). One difference: before run 1749 the owner corrected the NIC's MTU (9100 at the hypervisor) and brought the interface up; the runner's connection of run 1749 may have been opened while the path MTU was still wrong.

## Next

On the bed, from a node with no dmzd tables and loose pickup on: open a connection, takeover, rollback, keep traffic on it, takeover again; read
`conntrack -L` for the flow and the invalid counter (`conntrack -S`) before and after. A fix to weigh then: the adoption step deletes the
conntrack entries of the node's own connections (or all) before its window, so they are picked up fresh.
