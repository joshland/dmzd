# `dmzctl doctor`: the MTU checks (R-DOC)

`dmzctl doctor` ([cli.md](cli.md), the HA and key checks are in [ha.md](ha.md) and [alerts.md](alerts.md)) also checks the MTU of every interface and of the paths behind them (Q-NET-4, F-13). It is read-only and never
repairs: it names the interface, the number the kernel has, the number the config allows and the place to fix it. The finding ids are in [../ALERT-CATALOGUE.md](../ALERT-CATALOGUE.md) (`AL-NET-1` to `AL-NET-7`); a finding is an alert id of the doctor
only (the daemon's engine does not raise them). The code is `internal/ctl/doctor/mtu.go`; every command (`ip`, `ping`, `nft`) goes through one injected runner, so the checks are tested without root and without a network
(`internal/ctl/doctor/mtu_test.go`). Why the probes and the targets are what they are: [Q-NET-4](../decision/Q-NET-4.md).

**R-DOC-1** (built, gap; TestParseLinks_RDOC1, TestDeclaredMTU_RDOC1, TestCheckLinkMTUs_RDOC1, TestCheckLinkMTUs_RDOC1_Tunnels, TestDiagnose_RDOC1_SkipsWithoutMTUEnv; Q-NET-4, F-13) Link MTUs. `dmzctl doctor` shall read the kernel's MTU of every link (`ip -j -d link show`, and in each VPN
namespace for its tunnels) and compare it with what the config gives that interface, one finding `mtu.link <name>` each. The expected value of a **zone interface, the WAN and the HA interface** is the `mtu` of the declared link it sits on (R-CFG-42), else
1500; a **VLAN** without its own `mtu` takes its parent's (the 802.1Q tag rides outside the MTU, so the parent is the limit); a **6in4 tunnel** is `wan.ipv6.tunnel.mtu` (default 1480) and must also fit the WAN MTU minus 20; a **WireGuard tunnel** may be at
most the WAN MTU minus 60 (the WAN has no IPv6) or 80 (it has), the **admin overlay** and the **HA overlay** at most their underlay's MTU minus the same overhead (80 for the link-local overlay). A kernel MTU **above** the expected value, or a VLAN above
its parent, is a defect (AL-NET-1: the packets the path cannot carry are sent and dropped, the failure of rig runs 243 and 248); an exact-valued interface **below** it is a warning (AL-NET-6). A link the config names but the kernel does not have is not an MTU
finding. Gap: nothing sets a zone's MTU except the declared link (`links:`), so an undeclared zone interface is expected at 1500; the kernel's `ip` output is the only source (no netlink library).

**R-DOC-2** (built, gap; TestSweep_RDOC2, TestPing_RDOC2_Flags, TestPing_RDOC2_NoPing, TestOwnPaths_RDOC2, TestOwnPaths_RDOC2_LanClients, TestWanGateway_RDOC2; Q-NET-4) DF ping sweeps to the box's own endpoints. Unless `--no-probe`, the doctor shall sweep, for each
of the following, the largest IP packet that gets an answer with the DF bit set, from the egress link's MTU down to the floor (576 for IPv4, 1280 for IPv6): the **HA peer** (over the HA link, and the HA overlay peer in link-local mode), each **admin overlay peer**, the
**6in4 tunnel's far end**, each **WireGuard peer with an inner address** (from inside the tunnel's namespace, `ip netns exec`), the **WAN gateway** (`wan.gateway`, else the default route's next hop), and the **LAN neighbours** the kernel knows as REACHABLE or STALE. The probe is
`ping -c 1 -W 1 -M do -s <packet minus 28>` (IPv6: `ping -6 -M do -s <packet minus 48>`); the search tries the link MTU first (one probe when the whole link passes), then the floor, then halves. A largest packet below the link MTU is a defect
(AL-NET-2); for a LAN client it is a warning (AL-NET-7: the client's MTU is its own, but a zone MTU above it hangs the client's TLS). A target that does not answer at the floor is "no answer from the target" (a warning, no alert id), never an MTU
fault, and a host without `ping` is a warning. Gap: the LAN clients are the kernel's neighbour table, not the DHCP leases; a client that drops ICMP is silent.

**R-DOC-3** (built; TestCheckDoctor_RDOC3, TestEffectiveMTUTargets_RDOC3, TestGenerated_QCFG4_FilesMatchCatalogue; Q-NET-4) The override key `doctor.mtu_target`. The `doctor` section shall exist in schema_version 2 only (a schema 1 document is refused: `doctor: needs schema_version: 2`).
`mtu_target` is a list of unique unicast addresses of either family (not unspecified, loopback, multicast or link-local); the list **replaces** the built-in defaults of R-DOC-4, and an **empty list switches the internet probes off**. An absent key means the defaults.
The key is in `internal/config/schema_v2.json` (generated: `go test ./internal/sysctl -run Generated -update`) and in the model (`model.DoctorConf`, `Model.EffectiveMTUTargets`).

**R-DOC-4** (built, gap; TestInternet_RDOC4, TestInternet_RDOC4_NoAnswerText, TestEffectiveMTUTargets_RDOC3; Q-NET-4) The internet probe. Unless `--no-probe` or `doctor.mtu_target: []`, the doctor shall run the sweep of R-DOC-2 to the internet targets of both families: the defaults are IPv4
`8.8.8.8` (Google) and `1.1.1.1` (Cloudflare) and IPv6 `2001:4860:4860::8888` (Google) and `2606:4700:4700::1111` (Cloudflare); `9.9.9.9` (Quad9) is a suggestion for `doctor.mtu_target`, not a default. It runs **only when `dmzctl doctor` runs, never from the daemon**: the daemon's
doctor report (`GET /v1/doctor`) and the alert engine pass no probe environment and send no packet. IPv4 goes out of the WAN and is swept up to the WAN MTU; a largest packet below it is a warning (AL-NET-5: clients depend on path MTU discovery or the clamp of R-DOC-5). The IPv6
targets are swept up to the MTU of the IPv6 egress, and where the WAN's IPv6 is a **6in4 or Hurricane Electric tunnel** (`wan.ipv6.tunnel`) that egress is the tunnel, so the probe doubles as the tunnel check: the largest packet must equal the tunnel MTU (1480 over a 1500 underlay),
and a lower result is a tunnel configuration finding (AL-NET-3: a wrong `mtu`, a filtered ICMPv6 "packet too big", a black-holed path); without WAN IPv6 the IPv6 targets are not probed. A silent target is "no answer from the target" and never an MTU fault; when another target of
the same family answers, the silent one is only noted. Gap: that the four resolvers keep answering large DF pings is the owner's statement and is not verified; on the rig the target is `clic` (`doctor.mtu_target`), so rig runs never touch the internet.

**R-DOC-5** (built, gap; TestClamp_RDOC5; Q-NET-4, F-13) The missing MSS clamp. For every pair of a LAN zone and a WAN-side egress (the WAN, the 6in4 tunnel) whose kernel MTUs differ, the doctor shall read the live ruleset (`nft list ruleset`) and look for a
`tcp option maxseg size set` rule that is unconditional or names one of the two interfaces; without one it shall raise AL-NET-4 (a warning: TCP through the box then depends on path MTU discovery alone). Equal MTUs need no clamp and no finding. Gap: the rule is
matched as text; a clamp set by a hand-written rule outside dmzd's tables counts too.

**R-DOC-6** (planned; rig phase of F-13) The rig runs the doctor's MTU checks on `clic`'s side: a 1500-MTU LAN, then a 9000-byte LAN with a clamp; the block asserts exit 0 or 1 and the findings of R-DOC-1 and R-DOC-5. Not written: the rig is not run by this change.

**R-DOC-7** (planned; Q-WEB-8, Q-CLI-15, Q-WEB-7) The doctor shall raise: a **critical** finding while the `installer` account (R-SEC-44) exists or has a usable password ("a serious security bug", owner 2026-11-21); a warning while the `probe` login exists; a **critical** finding while an emergency listener is open (R-CLI-58), naming the address, the source network and the time left;
a finding when `dmzctl unmanage` was run (R-CLI-57) until acknowledged; and the warning of R-CLI-61 (gateway.yml changed since the last confirmed apply; on a Terraform-managed box, drift). The alert ids are allocated in docs/ALERT-CATALOGUE.md when they are built, with the test that checks them.
