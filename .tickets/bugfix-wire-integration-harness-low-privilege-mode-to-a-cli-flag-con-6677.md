---
id: con-6677
status: closed
deps: []
links: [con-c542]
created: 2026-07-31T15:07:47Z
type: bug
priority: 2
tags: [testing, integration, cli, lowpriv]
updated: 2026-12-16T21:59:40Z
---

# Wire integration harness low-privilege mode to a CLI flag

integration/__init__.py:26 accepts privileged: bool = True and its docstring states False is correct for a graph collected without AdminService/WMI. main.py:1387 calls it without that argument, so it always defaults to True, and no CLI flag exists. The only callers passing privileged= are tests/integration_lowpriv_fixtures_test.py:117,121 -- an implemented, documented, unit-tested mode reachable only from a test. Measured against a real lowpriv lab graph: privileged=True gives 29 pass / 43 fail / 1 skip; privileged=False gives 28 pass / 36 fail / 1 skip, skipping only 5 edge and 3 node cases. So the flag both is unreachable AND under-covers: 36 cases still fail at low privilege. This ticket covers the CLI wiring only; the requires_privilege tagging audit and fixture refresh are separate.

## Acceptance Criteria

A CLI flag selects low-privilege fixture mode, main.py passes it through, --help documents it, README documents it, and a test proves the flag reaches run_integration_tests.

## Notes

**2026-07-31T17:12:19Z**

Fixed via TDD. Added --integration-lowpriv (Testing panel) and extracted _run_integration_suite(graph_dir, results_path, lowpriv) in main.py so the lowpriv->privileged negation is testable rather than buried in the 1400-line command. Three tests written first and watched fail: help registration, lowpriv=True -> privileged=False, and default -> privileged=True. cli_option_panels_test.py's EXPECTED_PANEL map also needed the new option -- that test enumerates every option deliberately and caught the omission. README updated, including the existing example which paired MAYYHEM\lowpriv with --run-integration-tests and therefore demonstrated the bug. Verified: 903 passed / 5 skipped / 0 failed; ruff and mypy clean. NOTE: the flag alone only moves lowpriv failures 43 -> 36, because only 8 of a measured 34 privilege-dependent cases are tagged -- see con-c542 for the tagging work this unblocks.

**2026-08-01T19:45:58Z**

SUPERSEDED by --integration-privilege auto|high|low (plan 2026-07-31-compare-and-privilege-gating, Task 7). The boolean --integration-lowpriv this ticket added has been replaced by a three-way flag that is a strict superset: 'low' reproduces it exactly, 'high' forces the full fixture set for a partially-privileged run, and 'auto' -- the new default -- derives the verdict from whether adminservice_*/wmi_* tables actually returned rows, so a forgotten flag no longer asserts SCCM-admin-only cases against a collection that could never produce them. This ticket's acceptance criteria remain satisfied: a CLI flag selects low-privilege fixture mode (--integration-privilege low), main.py passes it through _resolve_integration_privileged, --help documents it, and tests/integration_privilege_test.py plus integration_cli_flags_test.py prove it reaches run_integration_tests. Staying closed; recorded here so the removal of --integration-lowpriv does not read as a revert.
