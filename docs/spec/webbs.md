# The web bootstrap (WEB)

`dmzd-webbs` is the browser form on the firewall box that drafts the first `gateway.yml` (Q-API-2). It runs as a regular user, is a
separate program (`cmd/dmzd-webbs`, `internal/webbs`), imports the core as a library and changes no core package. It is side-loaded
next to dmzd and installs its own package `dmzd-webbs`. Its decisions: [Q-API-2](../decision/Q-API-2.md). Its shapes are the HA
examples of [HA-SETUP.md](../HA-SETUP.md); the steps that make the secrets and pair the nodes are [BOOTSTRAP.md](../BOOTSTRAP.md).

**R-WEB-1** (built; TestNew_ListenChoice_RWEB14) The server shall listen on 127.0.0.1 (or ::1) on port 8444 by default. A host name is refused. Any other
address, the wildcard included, needs the admin's network choice (R-WEB-14). The default reaches the server with an SSH port forward (`ssh -L 8444:127.0.0.1:8444 <box>`),
which adds no firewall rule.

**R-WEB-2** (built; TestLogin_OneTimeCode_RWEB2, TestLogin_StopsAfterWrongCodes_RWEB2, TestCode_Shape_RWEB2) The server shall print one code of eight
characters (no look-alike characters) on the console. The code is typed by hand and works once: a right code opens one session, a second login is
refused, and a wrong code is counted; after the allowed number of wrong codes (5 by default) the server stops. The session cookie is `Secure`,
`HttpOnly` and `SameSite=Strict`; a page without it is redirected to the login.

**R-WEB-3** (built; TestPost_RefusesOtherSites_RWEB3, TestHeaders_RWEB3) Every answer shall carry `Content-Security-Policy: default-src 'none'`
(the pages have no script and no framing), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` (not `no-referrer`, which makes a browser send `Origin: null` on a form post). A post
whose origin is not the host the request was sent to is refused (403); an https origin equal to the request's host is accepted whatever the address (loopback, a forwarded name, or a network address chosen under R-WEB-14).

**R-WEB-4** (built; TestDraft_Standalone_RWEB4) The standalone form shall draft a `gateway.yml` (schema 2) that the core validator accepts. The form
checks what it can see (the hostname, the MAC addresses, the CIDRs, the DHCP range inside the LAN, the WAN gateway); the core validator decides the rest, and its
messages are shown on the page.

**R-WEB-5** (built, gap; TestDraft_VIPHA_RWEB5, TestDraft_YAMLNamesTheSharedKeysOfThePair_RWEB5) A static-VIP pair shall draft the `ha:` block of
schema 2 (the role, the HA interface, the peer, `vip.wan`, `vip.lan`, `vrid`, `auth_pass_file` and `sync_key_file`) with the shared addresses inside their
networks and the peer in the HA link's network. The draft names the files `dmzctl bootstrap` makes and carries no secret. Gap: the schema still takes the
peer as an IPv4 address; the decision that every pair uses IPv6 link-local (Q-HA-22) will change the peer and this shape with it.

**R-WEB-6** (built, gap; TestDraft_SharedHA_RWEB6) A shared-WAN pair shall draft `ha.wan.shared: true` with the WAN on DHCP, `peer_lan` (the other node's
own LAN address, inside the LAN), an optional `witness` inside the LAN, and the default takeback (delay 300 s). A static WAN address is refused on this
shape. Gap: as R-WEB-5, the peer is an IPv4 address in the schema as it stands.

**R-WEB-7** (built; TestFlow_Shapes_RWEB7, TestSave_RefusesAnInvalidDraft_RWEB7, TestSave_KeepsThePreviousFile_RWEB7) The save shall write only a draft
the validator accepts, to the local folder, mode 0640, through a temporary file and a rename. An existing `gateway.yml` is copied to
`gateway.yml.previous` first. The save step reposts every field of the check, so the file saved is the file checked.

**R-WEB-8** (built; TestInstall_ReplaceKeepsACopy_RWEB8, TestInstall_RefusesAnInvalidDraft_RWEB8) `dmzd-webbs install FILE` shall run only as root, validate
the file again, refuse to replace `/etc/dmz/gateway.yml` without `--replace`, keep the replaced file in `/var/lib/dmz/backup`, and write the new file
mode 0640 through a temporary file and a rename. It never writes an invalid draft.

**R-WEB-9** (built, gap) After a save, the console shall offer the install and ask for the sudo password itself; the web page never elevates. Gap: the
prompt and the `sudo` call are not driven by a test (they need a terminal).

**R-WEB-10** (not built; superseded by R-WEB-16, owner 2026-11-16) A browser-side strip of the export before it is sent is no longer the plan: the file is not sent at all (R-WEB-16). The server keeps its own strip (R-MIG-2) for the CLI.

**R-WEB-11** (built, gap) The certificate shall be the self-signed ECDSA P-256 certificate of `api.EnsureCert` (R-API-3), kept in the user's
configuration folder (key mode 0600, folder 0700), and the console shall print its SHA-256 fingerprint for the admin to compare with the browser's
warning. Gap: this program's start-up is not driven by a test (the same code is tested in `internal/api`).

**R-WEB-12** (built; TestListNICs_NameMACAndLink_RWEB12, TestPage_InterfaceChoices_RWEB12) The form shall list the physical NICs of the box by name, permanent MAC
and link presence (carrier), read from the kernel. A virtual interface, loopback and a port with no MAC are not listed. The WAN, LAN and HA-link choices, and each extra
zone, take a NIC from this list by its MAC; the interface names in the draft are typed by the admin.

**R-WEB-13** (built; TestDraft_ExtraZones_RWEB13, TestDraft_HALinkOnItsOwnNIC_RWEB13, TestFlow_ExtraZone_RWEB13) The form shall take up to two extra LAN zones, each on a
NIC of its own. The first LAN stays first in the `lan:` list (HA, VPN and bird refer to it). An extra zone is isolated by default: `to_wan: deny`, no
DHCP, DNS or other service unless the admin asks, and its `to_local` lists only the services it has. The draft refuses a NIC used twice (WAN, LAN, HA link or a zone), a
name used twice, a zone whose network overlaps another zone or the WAN, and a DHCP range outside its network. VLAN zones and bonds are R-WEB-15.

**R-WEB-14** (built; TestNew_ListenChoice_RWEB14, TestChoose_ListenMenu_RWEB14) On the console the admin shall choose where the server listens, when no `--listen`
is given: loopback first and the default, then all interfaces (0.0.0.0, with a warning that the WAN is reached too if it has an address), then each IPv4 address
of each NIC, labelled with its name, MAC and link presence. A choice other than loopback is a network choice (`Network`). The one-time code and the session rules of R-WEB-2 apply on every choice.

**R-WEB-15** (built, gap; TestDraft_WANBond_RWEB15, TestDraft_LANBondAndVLANs_RWEB15, TestDraft_VLANsOnTheLANNIC_RWEB15, TestFlow_BondAndVLAN_RWEB15) For host-level
redundancy and VLANs the form shall offer: a second NIC on the WAN or on the LAN, which makes that side an `active-backup` bond of the two NICs (miimon 100, the first
NIC primary); a VLAN id on the LAN, which puts the primary LAN on a VLAN link of one trunk (the LAN NIC, or the LAN bond); and an extra zone on a VLAN of that trunk
instead of a NIC of its own (a VLAN zone needs the LAN's VLAN id too). A plain draft declares no link. The draft refuses a VLAN id used twice, a VLAN outside 1 to 4094, a
zone with both a NIC and a VLAN, and a NIC used twice. The bond mode is `active-backup` only: LACP and balance modes need switch configuration and are not offered.
Gap: no bridge is offered, and nothing has been run on hardware: the tests check the draft against the core validator and the rendered `.netdev` and `.network` text. The
owner has no VLAN or bond test hardware yet (2026-11-16); a rig block is the proof when there is one.

**R-WEB-16** (built, gap; TestMigrate_RWEB16_BuildsForTheBrowser, TestMigrate_RWEB16_WasmMatchesNative, TestImport_RWEB16_CSP, TestImport_RWEB16_NoUpload, TestImport_RWEB16_Assets, TestImport_RWEB16_BrowserEndToEnd; owner, 2026-11-16: "Webbs should never transfer the files to server. WASM solution is acceptable") An OPNsense export that the admin imports in `webbs` shall be read and converted **in the admin's browser**: the migrator (`internal/migrate/opnsense`, the same `Convert` as `dmzctl migrate opnsense`, which stays as it is) is compiled to WebAssembly (`cmd/dmzd-migrate-wasm`, `GOOS=js GOARCH=wasm`), served by `webbs` from its own origin, and run by a page script on the file the admin picks. The file, and any credential in it, never leaves the admin's machine: the server receives no upload of the export. Only the resulting `gateway.yml` text (no credential: the migrator copies none) may be handed to the draft, and the report is shown in the browser. The CSP is `script-src 'self' 'wasm-unsafe-eval'` and nothing wider. The page is `/import` (script `internal/webbs/assets/migrate.js`, module built by `make webbs-wasm` and embedded; a build without it says "no browser migrator" and points to `dmzctl migrate`). Tests: node runs the module on the fixtures and matches the native `Convert` byte for byte with no credential value in the output; headless Chromium opens the page of a real server, picks an export and gets the `gateway.yml`, and the server sees only GETs. **Gap:** the release packaging does not run `make webbs-wasm` yet (the packaging files are master's); the converted `gateway.yml` is shown and downloaded, not handed to the draft form; the migrator's own coverage is that of `dmzctl migrate`.

**R-WEB-17** (built, gap; TestJoinAddr_RWEB17_FixedOctetsFollowTheCIDR, TestExpandPlan_RWEB17, TestFlow_Plan_RWEB17_JoinedAddressesAreDrafted, TestFlow_Plan_RWEB17_ASlash16TypesTwoOctets, TestFlow_Plan_RWEB17_DHCPRangeIsChecked, TestFlow_Plan_RWEB17_SharedWANTakesDHCP, TestPage_RWEB17_PlanBoxAndScript; owner, 2026-11-16, [Q-WEB-1](../decision/Q-WEB-1.md); mockup `docs/mockups/webbs.html`) The form shall be a wide page with a **network plan** at the top (an expandable box, open by default) and the node's own cards below. The plan holds, once for both nodes of a pair, each network (WAN, LAN, the HA link, up to two zones) as a base with its CIDR, its interface name, the WAN's static or dhcp choice and gateway, and the per-network services (DHCP with its range, the DNS resolver, a zone's internet access). A node then types only the **variable octets** of its own addresses: the octets the network's prefix does not fix (a /24 or /29 fixes three, a /16 two, so a /16 host is typed `0.1`; at least one octet is fixed). The server joins base and host part (`internal/webbs/plan.go`), so the posted fields of R-WEB-4 to R-WEB-15 are unchanged and a post with the full field and no host part still works; the core validator and the form checks decide the joined address (a host part outside its network, a DHCP range outside the LAN or in the wrong order are refused). A shared-WAN pair always drafts a DHCP WAN (R-WEB-6). Which sections show follows the shape (`:has()` in the style sheet, no script); the page script `/assets/form.js` (CSP `script-src 'self'`) only keeps the fixed text in step with the network field, adds and removes zones, and keeps the draft beside the form current by making the same post as the Check button. The page uses no inline style or script. **Gap:** the paired two-node view of the mockup is the pair mode of Q-WEB-1 (R-WEB-19 onwards); the script is checked for syntax and by the page test, not driven in a browser by a test.

**R-WEB-18** (built, gap; TestJoinAddr6_RWEB18, TestFlow_V6_RWEB18_StandaloneOnAllInterfaces, TestFlow_V6_RWEB18_ChooseOnlyTheTickedInterfaces, TestFlow_V6_RWEB18_APairHasNoWANIPv6AndAVIP, TestFlow_V6_RWEB18_AnEmptyPrefixIsRefused, TestFlow_V6_RWEB18_AZoneWithIPv6; owner, 2026-11-16: "We will also need to allow ipv6 on all interfaces, or at least a selection box to allow it on all interfaces") The network plan shall offer IPv6 as one choice: **off** (the default; the draft has no IPv6 key), **on all interfaces**, or **choose per interface** (a tick on each of the WAN, the LAN and each zone). The plan gives each LAN and zone its `/64` prefix once (`lan.ipv6.prefix`); a node types the host part, the low 64 bits (`2001:db8:1::` `[2]` `/64`), which the server joins like R-WEB-17 (`lan.ipv6.address`, this node's own). A pair also types the shared gateway's host part (`ha.vip.lan6`, R-VAL-331 to 335), which differs from both nodes' own. The WAN takes `slaac` or `static` (address and gateway) and only on a standalone box: with `ha` the schema accepts only a 6in4 tunnel (R-CFG-10), which the form does not draw, so a pair's WAN never has IPv6 and "all interfaces" skips it. A row with IPv6 on and no prefix is refused with a message, not drafted without it. The core validator decides the rest (R-VAL-82 to 91, R-VAL-121 to 129). **Gap:** the HA link is link-local only (nothing to choose); `ra` and `dns` keep their schema defaults; a zone of a pair with IPv6 is drafted but its pairing rule (`vip.lan6` is the first LAN's) was not run against a rig.
