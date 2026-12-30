---
id: ope-5186
status: closed
deps: []
links: []
created: 2026-07-01T13:49:51Z
type: task
priority: 2
tags: [sccm, local, logging]
updated: 2026-09-30T20:30:02Z
---

# Quiet expected non-SCCM-client root\CCM namespace error in local collector

On a Windows box that is local admin but NOT an SCCM client, root\CCM does not exist. _wmi_ccm() in collectors/local.py currently connects straight to root\CCM, catches the resulting WBEM_E_INVALID_NAMESPACE at ERROR level (with traceback under --debug), which cries wolf for an expected condition. Fix: pre-check by connecting to root, enumerating child namespaces (__NAMESPACE), and only connecting to root\CCM when CCM is present. Absent -> INFO skip, no traceback. Cannot reach root / enumeration fails -> ERROR (genuine WMI problem). Connected -> INFO as today.

## Notes

**2026-07-01T13:54:53Z**

Implemented in src/openhound_sccm/collectors/local.py _wmi_ccm(): connect to root first (ERROR on failure), enumerate __NAMESPACE child namespaces, skip at INFO when CCM absent (non-client box), connect to root\CCM and INFO on success, ERROR if that connect fails. Tests: tests/local_wmi_ccm_test.py (6 cases, win32com faked via sys.modules). Full suite 576 passed / 5 skipped. ruff clean; mypy pre-existing errors only (module-global + logger.verbose pattern, not in _wmi_ccm).
