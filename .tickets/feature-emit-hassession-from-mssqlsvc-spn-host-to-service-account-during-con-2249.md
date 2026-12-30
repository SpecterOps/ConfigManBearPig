---
id: con-2249
status: closed
deps: []
links: [con-c509]
created: 2026-07-31T18:32:21Z
type: feature
priority: 2
tags: [sccm, ldap, mssql, lowpriv, edges]
updated: 2026-12-16T21:59:40Z
---

# Emit HasSession from MSSQLSvc SPN host to service account during low-priv LDAP

@_Mayyhem (fixture review 2026-07-31): 'HasSession should be created from the Computer in the host portion of an MSSQLSvc SPN to the service account during unprivileged LDAP collection.' Currently edge-hassession-cas-db and edge-hassession-ps1-db PASS privileged and FAIL unprivileged (not found). AD holds the needed data at low privilege: sqlsccmsvc carries MSSQLSvc/ps1-db.mayyhem.com:1433, MSSQLSvc/cas-db.mayyhem.com:1433 and MSSQLSvc/ps2-pss:1433, so the host->service-account mapping is readable by any domain user. Both cases should therefore be UNPRIVILEGED, not tagged requires_privilege.

## Acceptance Criteria

A lowpriv collection emits HasSession from the SPN host computer to the SPN-holding service account; edge-hassession-cas-db and edge-hassession-ps1-db pass unprivileged.

## Notes

**2026-07-31T22:21:53Z**

FIXED by the same change as con-c509 -- see that ticket for the full root cause. Both edge-hassession-cas-db and edge-hassession-ps1-db were already present in graph_edges at low privilege (source ['LDAP-MSSQLSvcSPN']); they failed only because their shared target, the sqlsccmsvc account, had no samAccountName. Giving the SPN holder a real node_user row fixed both. Verified on a fresh unprivileged collection.
