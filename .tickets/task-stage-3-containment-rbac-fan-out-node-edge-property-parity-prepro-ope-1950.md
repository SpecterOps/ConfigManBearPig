---
id: ope-1950
status: closed
deps: []
links: []
created: 2026-06-24T21:37:54Z
type: task
priority: 1
assignee: Mayyhem
tags: [sccm, preproc, convert, stage3, edges, properties, parity]
updated: 2026-09-30T20:30:02Z
---

# Stage 3: Containment + RBAC fan-out + node/edge property parity (preproc/convert port)

Port CMBP Containment + RBAC fan-out (10 edges) AND a full node/edge property-parity pass so BloodHound entity panels are populated. Design: docs/superpowers/specs/2026-06-16-sccm-preproc-convert-design.md (Stage 3, Resolved 2026-06-24). Three workstreams: WS-1 typed collection_source VARCHAR[] column on graph_edges (retrofit all Stage 1/2 edge builders + array-union dedup); WS-2 four edge builders (_edge_contains, _edge_rbac_role_grants [7 role kinds via graph_edges joins + role-id->kind map], _edge_all_permissions [SMS0001R + SMS00001 & SMS00004], _edge_assign_all_permissions [SMS Provider computer -> non-secondary sites]); WS-3 full CMBP property parity for the 8 existing node kinds (relationship lists built raw/faithful in preproc node coalesces from raw tables, no edge->node aggregation; MSSQL parity deferred to Stage 5). WS-4 tests + code-tour validation harness + README Node/Edge Reference + ARCHITECTURE.md 11c update. Plan TBD via writing-plans.

## Notes

**2026-06-25T15:35:48Z**

Stage 3 code+tests+docs+harness complete (subagent-driven, all task reviews + final whole-branch review APPROVED, no must-fix). Suite 476 passed/5 skipped. All STAGED, not committed (CLAUDE.md). D4 = user real-data lab validation (tour_driver_stage3.py + docs/superpowers/plans/2026-06-24-...-stage3-validation.md), then commit. Optional follow-ups noted in ledger.
