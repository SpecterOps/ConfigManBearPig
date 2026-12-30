---
id: ope-0112
status: closed
deps: []
links: [ope-7e54]
created: 2026-06-03T19:29:02Z
type: task
priority: 2
updated: 2026-12-16T21:59:40Z
---

# Concurrent per-host collection framework (reusable engine + SCCM stubs) -type task -priority 1 -description Build the portable phased_pipeline engine (work queue, bounded streams, ordered per-target phase runner, thread pool with recursion + quiescent shutdown) and the SCCM adapter that plugs in stub phases, per-table emit resources, two-stage main.py orchestration, and per-host log blocks. Stubs only; real collectors are follow-ups. Plan: sccm/sccm/docs/superpowers/plans/2026-06-03-per-host-collection-framework.md

## Notes

**2026-06-03T20:52:39Z**

Framework complete: portable phased_pipeline engine (WorkQueue/streams/run_pipeline) + SCCM adapter (per-table emit resources, two-stage main.py orchestration, --threads default 10, per-host log blocks). All phases are stubs (collectors/stubs.py); real collectors are follow-ups ope-7e54/3d28/b287/c660/9d62/676f. 43 framework tests pass; full suite 113 passed + 34 subtests (1 pre-existing convert failure unrelated). Code-reviewed (shutdown/quiescence fixes) and simplified. Tour: sccm/sccm/docs/per-host-collection-framework-tour.md
