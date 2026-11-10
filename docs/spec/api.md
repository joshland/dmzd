# The management API (R-API)

`dmzd serve` answers a JSON API (`internal/api`) on a root-only unix socket and, when asked, on a TLS listener. `dmzctl`, `dmz-mcp`, the web UI, the Terraform
provider and the HA peer are its clients. The staging and the reasoning are in [../design/overlay-api-v2.md](../design/overlay-api-v2.md) (S2, S5); the HA peer's
calls (config sync, tunnel keys, pair facts, DNS events) are specified in [../contracts/peer-sync.md](../contracts/peer-sync.md) and
[../contracts/dns-events-api.md](../contracts/dns-events-api.md); the apply sequence behind plan, apply, confirm and rollback is R-APPLY-50 to 56 in [apply.md](apply.md);
the audit log, body limit and timeouts are R-SEC-35 to 37 in [security.md](security.md). The document the server publishes is the schema (`GET /v1/openapi.json`, `internal/api/openapi.json`).

**R-API-1** (built; TestVersionAndOpenAPI, TestValidate, TestPlanApplyConfirm, TestInvalidDocumentIs422) `dmzd serve` shall serve validate, plan, apply, confirm, rollback, status, config (read), version and the OpenAPI document on a unix socket that only root can reach. A document that does not validate is refused with 422 and its error list.

**R-API-2** (built; TestTokenScopes, TestTokenFileHoldsOnlyHashes) A network request shall carry a bearer token with a scope: `read` < `plan` < `apply` < `admin`, each including the one before, and the narrow `events` scope that may post DHCP lease events and nothing else (Q-DNS-6). The scope a route needs is one table in code (`needScope`), used by the SSH proxy as well (Q-REMOTE-1): plan and validate need `plan`; apply, confirm, rollback, sync apply and push and alert acknowledgement need `apply`; the tunnel-key exchange needs `peer` (R-SEC-40); tokens and the audit log need `admin`; the rest `read`. An apply whose document changes a protected key needs `admin` besides (R-SEC-39). Only the SHA-256 of a token is stored, in a root-only file; the secret is shown once at `dmzd token create`.

**R-API-3** (built, gap; TestCheckListenAddr, TestTLSListenerRoundTrip, TestAuditLine) The network listener shall be off by default and started only by `--listen IP:PORT`; it refuses a wildcard address and a name (it would answer on the WAN), serves TLS (a certificate given, or a self-signed ECDSA P-256 one written beside the key at mode 0600) and puts the bearer-token check and the audit log in front of every handler. Gaps: the address given is only checked for not being a wildcard, so nothing stops an operator from naming a WAN address (the design says the management address only, never the WAN); and the design's mutual TLS for a fleet and for providers is not built, only bearer tokens over TLS with the peer's certificate pinned.

**R-API-4** (built; TestUIIsServedWithoutATokenButTheAPIIsNot) The embedded web UI (`/ui/`, one page, no build step) shall be served without a token; every `/v1` route behind it needs one.

**R-API-5** (built; TestPushSharedSections, TestPushRefusedWithoutThePinnedCertificate, TestSyncRefusesAnUnsharedSection, TestTunnelKeys_RHA21_PrivateKeysNeedPeerScope) The HA peer shall be reached only with its pinned certificate and a token of scope `apply`; `POST /v1/sync/push` carries only the shared sections and refuses an unshared one. The messages are in the peer-sync contract.

**R-API-6** (not built) The API shall offer `PUT /v1/config` (write the configuration through the plan, apply and confirm sequence) and a node path that proxies a request to the HA peer over the overlay (design S2). Today a configuration is written with `dmzctl edit`/`apply`, and a peer is reached with `dmzctl --host` (SSH proxy) or the sync endpoints.
