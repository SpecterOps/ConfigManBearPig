---
id: ope-0495
status: closed
deps: []
links: [ope-1950, ope-3de2, ope-57cf, ope-6716, ope-86f8, ope-9271, ope-d820, ope-df0e, ope-ec50, Ope-rhzx]
created: 2026-07-14T19:09:50Z
type: task
priority: 1
updated: 2026-12-16T21:59:40Z
---

# SCCM collector vs live CMBP unit-test parity gaps (2026-07-14 comparison)

Live comparison of Invoke-ConfigManBearPigUnitTests.ps1 against CMBP vs the OpenHound collector (All methods + DisablePossibleEdges, mayyhem.com, 2026-07-14). CMBP: 53 PASS/7 FAIL. OpenHound: 29 PASS/31 FAIL (32 with possible edges ON). 28 regressions, ~25 are real gaps (enabling possible edges recovers only 3). Themes: (1) MSSQL login/user layer under-populated - only ~1 of 4 site servers get logins/users (HasLogin 5->1, MemberOf 9->2, IsMappedTo 5->1, GetTGS 5->1) [see ope-6716]; (2) SCCM client-device edges HasClient/HasMember/HasPrimaryUser/HasADLastLogonUser - PS1-DEV correlation [see ope-9271]; (3) LocalAdminRequired DP + passive->primary missing (13->7) [see ope-9271]; (4) coerce/relay incomplete even ungated - CoerceAndRelayToAdminService=0, MSSQL 5->1, SMB 5->3 [reopen ope-d820]; (5) SCCM_IsAssigned/IsMappedTo counts [see ope-1950]; (6) HasSession target sqlsccmsvc not matched. OpenHound is MORE correct on 4 MSSQL count tests. Full report: sccm/tests/live-comparison/SUMMARY.md + report.md.

## Notes

**2026-07-14T20:12:11Z**

MSSQL login/user under-population RESOLVED (see ope-57cf): logins 1->4, live kit PASS 29->37, 0 blast-radius regressions. Remaining MSSQL failures are the SEPARATE service-account (sqlsccmsvc) layer: HasSession(x2), GetTGS, GetAdminTGS, ServiceAccountFor - edges exist but don't match the samAccountName=sqlsccmsvc User endpoint. Other open clusters unchanged: coerce/relay (ope-d820), SCCM client-device edges + admin-assignment (ope-9271/ope-1950).

**2026-07-14T21:06:51Z**

MSSQL service-account (sqlsccmsvc) cluster RESOLVED (see ope-3de2): User nodes now carry samAccountName (0/99->99/99); live kit PASS 37->42, 0 blast-radius regressions. Remaining 15 regressions: 8 coerce/relay (ope-d820), 4 SCCM client-device edges HasClient/HasMember/HasPrimaryUser/HasADLastLogonUser (ope-9271), 2 admin-assignment IsAssigned/IsMappedTo (ope-1950), 1 SCCM_AssignAllPermissions count.

**2026-07-15T14:37:10Z**

PARITY ACHIEVED (pending final fresh-collect confirmation): OpenHound 55 PASS vs CMBP 53 (re-processed fresh data). Clusters fixed this session: A client-device @site name (ope-ec50), C DB AssignAllPermissions own-site (ope-df0e), D coerce/relay flag NTLM semantics (ope-86f8). B admin-assignment dupes: kept OpenHound dedup (exceeds CMBP) per user - 2 kit 'failures' are CMBP-dupe artifacts. Remaining 3 both-fail are CMBP baseline (FullAdministrator count, HasCurrentUser needs manual lab affinity, CoerceAndRelayToSMB ps1-psv signing=null). CMBP bugs found: (1) duplicate IsAssigned/IsMappedTo edges, (2) coerce edges to 'IgnoreMe' scaffolding node, (3) typo'd kind CoerceAndRelaytoSMB. OpenHound has none.

**2026-07-15T19:04:33Z**

Audit close (2026-07-15): live CMBP parity achieved on a fresh end-to-end collect (OpenHound 55 PASS / 5 FAIL vs CMBP 53 PASS / 7 FAIL); all named clusters resolved (MSSQL login layer, service-account/samAccountName, client-device @site, DB AssignAllPermissions, coerce/relay NTLM semantics). The 5 residual failures are CMBP-side bugs, stale test counts, or absent lab data. Caveat: 3 genuinely-unimplemented edge kinds (SCCM_AssignSpecificPermissions, a distinct NAA edge, MSSQL_LinkedAsAdmin) have 0 real instances in the lab and remain tracked under ope-rhzx et al. for environments that contain them.
