---
id: ope-6569
status: closed
deps: []
links: []
created: 2026-07-23T19:58:53Z
type: task
priority: 2
tags: [sccm, logging, preproc]
updated: 2026-09-30T20:30:02Z
---

# Quiet expected http_/smb_ fallback-table misses in preproc (WARNING->DEBUG when a privileged transport ran)

The preproc transform 'node_computer<-http_smsproviders' logs a WARNING 'skipped (missing source)' whenever the http_smsproviders table is absent. Root cause (not a bug): the SMS Provider host IS the AdminService host, so it is privileged-collected and the HTTP fallback probe is skipped (per_host_phases.py:116-123, mirrors ps1:8617); the http_smsproviders dlt resource yields 0 rows so dlt never creates the table. Same applies to smb_* when every host is privileged-collected. Fix: extend the SCCM expected_miss predicate (transforms.py _sccm_sibling_miss) so an absent http_*/smb_* fallback role table downgrades WARNING->DEBUG ONLY when a privileged transport ran this collection (any adminservice_*/wmi_* table exists). In HTTP-only/SMB-only runs (no privileged table) the miss stays a WARNING. Add targeted tests in tests/transforms_safe_fallback_test.py and update ARCHITECTURE.md logging/diagnostics section.

## Notes

**2026-07-23T20:09:15Z**

Implemented: renamed _sccm_sibling_miss -> _sccm_expected_miss in transforms.py and added _privileged_transport_ran helper. A missing http_*/smb_* fallback role table now downgrades WARNING->DEBUG only when any adminservice_*/wmi_* table exists (a privileged transport ran); in HTTP-only/SMB-only runs it stays WARNING. Added 4 tests (d-g) in tests/transforms_safe_fallback_test.py (7/7 pass); 37/37 pass across transforms_*+node_computer tests. Verified on real rename_check/lookup.duckdb: http_smsproviders & smb_computers -> DEBUG, node_computer -> WARNING. Updated ARCHITECTURE.md sec 10 diagnostic bullet + fixed 3 drifted transforms.py line refs (_safe:90, _ensure_columns:101, _arr:124). No README change (log-level only, no node/edge/CLI surface change). Offline-verified; awaiting user test/commit.
