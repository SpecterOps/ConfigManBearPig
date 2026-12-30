---
id: ope-1172
status: closed
deps: []
links: []
created: 2026-06-09T14:29:48Z
type: task
priority: 2
updated: 2026-11-17T20:41:33Z
---

# Test different port / named instance

Implemented per-instance SQL discovery and collection using the approved shared
parser/Browser helpers. Registry inventory, ports, engine accounts and protection
settings stay paired. Conflicting accounts remain raw candidates; unresolved
instances do not become another engine's port-1433 observations.

SCCM uses its reported site port, site-server registry mapping, matching-instance
facts, the only verified static SQL listener, then an explained 1433 fallback.
The latter two are marked assumptions and omitted when possible edges are
disabled. Static status requires explicitly enabled TCP and a read, empty dynamic
setting; the listener must answer the SQL probe. Existing IDs and schemas stay.

Verification: 257 SCCM, 127 common and 141 MSSQL affected checks passed on Windows
and WSL, plus lint/types, local-wheel installs, live registry-only site mappings,
Windows lowpriv fallback and named-instance output on both platforms. Cached
output remains 99 nodes / 307 edges with zero differences except last_seen.
Nondefault/multiple-engine cases are tested offline; no extra live engine was
installed. Publication/dependency minimums remain separate release work.

[Implementation, alternatives and verification evidence](../docs/changes/2026-11-10-sql-instance-evidence.md).
The single outside-repository review guide has been exercised. The owner reviews
and performs all git actions. The separate WSL-to-Windows metadata-copy issue is
not part of this completed SQL discovery ticket.

The owner approved a further conventional-port connection attempt on November 17:
try one anonymous 1433 endpoint per host when a named port remains unresolved,
then associate instance/account facts only after SQL confirms a matching name.
Independent measurements remain usable when the name is unread or different.
Shared and collector verification is recorded in
`openhound-collector-common/docs/changes/2026-11-17-sql-port-fallback.md`.
