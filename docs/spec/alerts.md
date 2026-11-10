# The alert engine (R-ALERT)

dmzd runs its own alert engine over the metrics it collects (`internal/alerts`); `dmzctl doctor` checks the same conditions on demand. The ids, severities,
conditions and handlers are the catalogue in [../ALERT-CATALOGUE.md](../ALERT-CATALOGUE.md); the metrics and the external setup (Prometheus, Alertmanager, Grafana) are in [../OBSERVABILITY.md](../OBSERVABILITY.md).

**R-ALERT-1** (built; TestProblemDebounceFiresAndResolves, TestAShortBlipNeverFires) A *problem* alert shall fire after its condition has held for its `for` time and resolve after it has been clear as long, so a short blip never fires.

**R-ALERT-2** (built; TestDefectFiresAtOnceAndStaysUntilAcknowledged) A *defect* alert (a bug or a broken invariant) shall fire at once and stay until an operator acknowledges it.

**R-ALERT-3** (built; TestCatalogue_ListsEveryAlertIdInCode) Every alert id the code raises, `AL-<AREA>-<n>`, shall have a row in the catalogue with its class, severity, condition, `for`, requirement and handler; the gate is a test.

**R-ALERT-4** (built; TestMetricsAndAlertsEndpoints) Firing alerts shall be visible in `GET /v1/alerts` (`dmzctl alerts`), in the metric `dmz_alert_firing` and in the journal; acknowledging one (`POST /v1/alerts/ack`) needs the `apply` scope (R-API-2) and an alert that is not firing is a 404.

**R-ALERT-5** (built; TestHADriftConds_QHA12, TestSyncFailConds_QHA12) On an HA node the engine shall raise AL-HA-15 (a shared section differs from the peer's, after a 3 minute hold) and AL-HA-16 (the last sync failed), and neither while `dmzctl ha sync off` is in force (Q-HA-12).

**R-ALERT-6** (built; TestWGKeyConds, TestHAKeyConds, TestWGKeyAlertThroughEngine, TestSysctlConds_QCFG4) The engine shall raise AL-WG-1 to 3 for a tunnel's missing or too-open key files, AL-HA-11 for a public key that differs from the peer's, and AL-SYS-1 for a dangerous sysctl key that overrides a core feature.

**R-ALERT-7** (not built) Alerts for the witness and the lease, flapping detection, a lost routing neighbour, push channels (webhook, mail), persistence of alert state across a restart and the peer's alerts over the HA channel. Alertmanager covers the push channels meanwhile.
