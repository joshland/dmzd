# The alert engine (R-ALERT)

dmzd runs its own alert engine over the metrics it collects (`internal/alerts`); `dmzctl doctor` checks the same conditions on demand. The ids, severities,
conditions and handlers are the catalogue in [../ALERT-CATALOGUE.md](../ALERT-CATALOGUE.md); the metrics and the external setup (Prometheus, Alertmanager, Grafana) are in [../OBSERVABILITY.md](../OBSERVABILITY.md).

**R-ALERT-1** (built; TestProblemDebounceFiresAndResolves, TestAShortBlipNeverFires) A *problem* alert shall fire after its condition has held for its `for` time and resolve after it has been clear as long, so a short blip never fires.

**R-ALERT-2** (built; TestDefectFiresAtOnceAndStaysUntilAcknowledged) A *defect* alert (a bug or a broken invariant) shall fire at once and stay until an operator acknowledges it.

**R-ALERT-3** (built; TestCatalogue_ListsEveryAlertIdInCode) Every alert id the code raises, `AL-<AREA>-<n>`, shall have a row in the catalogue with its class, severity, condition, `for`, requirement and handler; the gate is a test.

**R-ALERT-4** (built, gap; TestMetricsAndAlertsEndpoints) Firing alerts shall be visible in `GET /v1/alerts` and in the metric `dmz_alert_firing{id,severity,subject}`; acknowledging one (`POST /v1/alerts/ack`) needs the `apply` scope (R-API-2) and an alert that is not firing is a 404. Gap: there is no `dmzctl alerts` command and the engine writes no journal entry per state change (R-ALERT-7); `dmzctl doctor` and the API are the local views.

**R-ALERT-5** (built; TestHADriftConds_QHA12, TestSyncFailConds_QHA12) On an HA node the engine shall raise AL-HA-15 (a shared section differs from the peer's, after a 3 minute hold) and AL-HA-16 (the last sync failed), and neither while `dmzctl ha sync off` is in force (Q-HA-12).

**R-ALERT-6** (built; TestWGKeyConds, TestHAKeyConds, TestWGKeyAlertThroughEngine, TestSysctlConds_QCFG4) The engine shall raise AL-WG-1 to 3 for a tunnel's missing or too-open key files, AL-HA-11 for a public key that differs from the peer's, and AL-SYS-1 for a dangerous sysctl key that overrides a core feature.

**R-ALERT-7** (not built) What the alerting design asks for and nothing builds: `dmzctl alerts [--all] [ack ID]` (exit 0 none firing, 1 warning, 2 critical); a journal entry per state change (`SyslogIdentifier=dmzd`, fields `ALERT_ID`, `ALERT_STATE`, `ALERT_SEVERITY`); flapping detection (a problem that fires and resolves more than 3 times in 10 minutes becomes one `flapping` alert); a diagnostics bundle written once for a defect, at `/var/lib/dmz/diag/<time>-<id>.tar.zst`; alerts for the witness and the lease (AL-WIT-*); a lost routing neighbour; push channels (signed webhook, e-mail through a relay, queued on disk and retried; `dmzctl alerts channel add` and `alerts test`); the requirement that a lease witness comes with a working push channel (AL-HA-13 stays firing without one, Q-LEASE-6); persistence of alert state across a restart; and the peer's alerts over the HA channel. Alertmanager covers the push channels meanwhile (docs/OBSERVABILITY.md).
