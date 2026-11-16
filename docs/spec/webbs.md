# The web bootstrap (WEB)

`dmzd-webbs` is the browser form on the firewall box that drafts the first `gateway.yml` (Q-API-2). It runs as a regular user, is a
separate program (`cmd/dmzd-webbs`, `internal/webbs`), imports the core as a library and changes no core package. It is side-loaded
next to dmzd and installs its own package `dmzd-webbs`. Its decisions: [Q-API-2](../decision/Q-API-2.md). Its shapes are the HA
examples of [HA-SETUP.md](../HA-SETUP.md); the steps that make the secrets and pair the nodes are [BOOTSTRAP.md](../BOOTSTRAP.md).

**R-WEB-1** (built; TestNew_LoopbackOnly_RWEB1) The server shall listen only on a loopback address (127.0.0.1 or ::1, port 8444 by default). A wildcard, a
LAN or WAN address and a host name are refused at start. The admin reaches it with an SSH port forward (`ssh -L 8444:127.0.0.1:8444 <box>`), which adds no
firewall rule.

**R-WEB-2** (built; TestLogin_OneTimeCode_RWEB2, TestLogin_StopsAfterWrongCodes_RWEB2, TestCode_Shape_RWEB2) The server shall print one code of eight
characters (no look-alike characters) on the console. The code is typed by hand and works once: a right code opens one session, a second login is
refused, and a wrong code is counted; after the allowed number of wrong codes (5 by default) the server stops. The session cookie is `Secure`,
`HttpOnly` and `SameSite=Strict`; a page without it is redirected to the login.

**R-WEB-3** (built; TestPost_RefusesOtherSites_RWEB3, TestHeaders_RWEB3) Every answer shall carry `Content-Security-Policy: default-src 'none'`
(the pages have no script and no framing), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. A post
that states an origin other than this server's is refused (403).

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

**R-WEB-10** (not built) The browser shall strip every credential and certificate from an OPNsense or pfSense export before it is sent, and the server
shall keep its own strip (R-MIG-2). Planned with the migration upload ([Q-MIG-3](../decision/Q-MIG-3.md), [NEXT-RELEASE.md](../NEXT-RELEASE.md) section 1a).

**R-WEB-11** (built, gap) The certificate shall be the self-signed ECDSA P-256 certificate of `api.EnsureCert` (R-API-3), kept in the user's
configuration folder (key mode 0600, folder 0700), and the console shall print its SHA-256 fingerprint for the admin to compare with the browser's
warning. Gap: this program's start-up is not driven by a test (the same code is tested in `internal/api`).
