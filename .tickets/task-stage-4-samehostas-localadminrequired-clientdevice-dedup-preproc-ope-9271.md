---
id: ope-9271
status: closed
deps: []
links: []
created: 2026-06-29T14:24:20Z
type: task
priority: 1
assignee: cthompson
tags: [sccm, preproc, convert, stage4]
updated: 2026-09-30T20:30:02Z
---

# Stage 4: SameHostAs + LocalAdminRequired + ClientDevice dedup (preproc/convert port)

Stage 4 of the CMBP preproc/convert port: add SameHostAs (Computer<->ClientDevice, both directions) and LocalAdminRequired (site-server -> other site systems mesh) edges, plus the duplicate-ClientDevice merge. Prereq: resolve real-client ad_domain_sid from SMS_R_System (CMBP :7388). Dedup runs BEFORE edges (no edge-rewrite). Pure transforms.py + 2 edge-kind constants; convert/models unchanged. Spec: docs/superpowers/specs/2026-06-16-sccm-preproc-convert-design.md sec6 Stage 4.

## Notes

**2026-06-29T14:29:13Z**

Plan written + SQL de-risked (duckdb 1.5.2): docs/superpowers/plans/2026-06-29-sccm-preproc-convert-stage4.md. 6 phases A-F. Grilled decisions: dedup BEFORE edges (no graph_edges rewrite); SameHostAs collection_source=SCCM_Invoke-PostProcessing; real-client ad_domain_sid via coalesce(existing, r_system.sid on sms_unique_identifier=smsid, CMBP :7388). Pure transforms.py + 2 edge constants; convert/models unchanged (SCCMClientDevice already maps ad_domain_sid->ADDomainSID).

**2026-06-29T14:59:39Z**

Added Phase 0 (grilled 2026-06-29): rename port-added client-device flag possible -> is_confirmed_active_client (logical INVERSE: true=real SCCM client, false=SPN-inferred). Pure rename+invert, no recency math. Touches transforms.py (5 spots), graph.py:221, models/sccm_client_device.py (field+emission), README node ref, + 3 stage-2/3 tests. --disable-possible-edges / disable_possible_edges / _node_client_device_possible feature naming intentionally UNCHANGED (separate concept).

**2026-06-29T15:57:27Z**

IMPLEMENTED (awaiting user commit). 7 units via subagent-driven dev, each TDD + 2-stage reviewed; final whole-branch review (opus) = Ready to merge YES, no Critical/Important. Full suite 497 passed / 5 skipped / 0 failed; ruff clean. NO commits per CLAUDE.md. Validation harness: docs/superpowers/plans/2026-06-29-sccm-preproc-convert-stage4-validation.md. Cosmetic: fixed comment wording + array_agg double-space post-review.
