---
id: ope-6716
status: closed
deps: [ope-6aa7]
links: []
created: 2026-06-29T19:54:17Z
type: task
priority: 1
tags: [sccm, stage5, mssql, preproc, convert]
updated: 2026-09-30T20:30:02Z
---

# SCCM preproc/convert Stage 5 - MSSQL nodes and edges

Port the MSSQL portion of ConfigManBearPig.ps1 into the SCCM collector's preproc/convert. Build 6 MSSQL_* node tables (Server/Database/ServerRole/DatabaseRole/Login/DatabaseUser) via a merge of mssql_server_instances + remoteregistry_mssql_servers + per-(site,SQL-host) SCCM resolution keyed on host_sid:port, plus ~14 MSSQL edges into graph_edges. Logins/DatabaseUsers inferred from sysadmin computers (Primary Site Server/SMS Provider) per-computer DNS domain. Fold-in fixes: populate role members (CMBP scope-bug), real SQL port for TGS edges, capture non-SCCM servers, add strictEncryption/instanceNames port props. Site MSSQL props already done in Stage 3/4.

## Notes

**2026-06-29T20:10:07Z**

Plan written: docs/superpowers/plans/2026-06-29-sccm-preproc-convert-stage5.md. Grilled decisions: (1) MSSQL_Server = merge of mssql_server_instances + remoteregistry_mssql_servers + per-(site,SQL-host) SCCM resolution keyed host_sid:port; (2) Login/DatabaseUser id from per-computer DNS domain; (3) fold-in fixes ON: populate role members, real SQL port for TGS edges, capture non-SCCM servers, port-only strictEncryption/instanceNames; (4) environmentid=SQL host domain SID; (5) site MSSQL props already done Stage3/4 - NOT touched.

**2026-06-29T21:30:10Z**

Reconciled plan with the AD/SCCM output split (ope-6aa7): NODE_SPECS->SCCM_NODE_SPECS/AD_NODE_SPECS, EDGE_SPECS->SCCM_/AD_EDGE_SPECS, + transforms._graph_edges_split. Stage 5 changes: MSSQL nodes append to SCCM_NODE_SPECS (node_backfill now in AD_NODE_SPECS, so no 'before backfill'); test imports SCCM_NODE_SPECS and asserts node_backfill NOT in it. MSSQL edges unchanged (still into graph_edges); _graph_edges_split auto-routes AD-touching ones (HostFor/ExecuteOnHost/HasLogin/GetTGS/ServiceAccountFor/GetAdminTGS) to graph_edges_ad and pure-MSSQL/SCCM ones to graph_edges_sccm. No change to _graph_edges_split. Added split-routing regression test + new locked decision #8. Baseline now = post-Stage-4 + ope-6aa7.
