---
id: ope-2732
status: closed
deps: []
links: []
created: 2026-06-05T17:53:45Z
type: task
priority: 1
tags: [registry, smb, bugfix]
updated: 2026-09-30T20:30:02Z
---

# Fix RemoteRegistry trigger-start race + double-logoff in registry collector

First RemoteRegistry connect often fails with STATUS_PIPE_NOT_AVAILABLE because the target's RemoteRegistry service is trigger-started and the \winreg pipe isn't listening yet on the first open. Second attempt works. Fix: retry the winreg bind (3 tries, 1.5s apart) only on STATUS_PIPE_NOT_AVAILABLE, mirroring native OpenRemoteBaseKey behavior. Also fix double-logoff in _RegistryProbe that emits a spurious STATUS_USER_SESSION_DELETED ERROR by letting __exit__ own the single logoff.

## Notes

**2026-06-05T17:56:27Z**

Implemented: targeted retry loop on STATUS_PIPE_NOT_AVAILABLE (3 tries, 1.5s apart) in _RegistryProbe.__enter__; removed redundant logoff in bind-failure path so __exit__ owns the single logoff (kills the spurious STATUS_USER_SESSION_DELETED). Validated: py_compile OK; retry-decision logic checked against real impacket (PIPE_NOT_AVAILABLE->retry, ACCESS_DENIED->fail-fast); ruff adds 0 new findings; tests/test_smb_sso.py + tests/test_per_host_phases.py = 23 passed. Pending: live-host verification by user.

**2026-06-05T18:12:22Z**

Added regression tests in tests/test_smb_sso.py: (1) retries on STATUS_PIPE_NOT_AVAILABLE twice then succeeds (asserts 3 attempts + sleeps==[1.5,1.5]); (2) fails fast on STATUS_ACCESS_DENIED (1 attempt, no sleep). Mutation-checked: with WINREG_BIND_RETRIES=1 the retry test fails as expected; restored to 3. Full tests/test_smb_sso.py = 18 passed.
