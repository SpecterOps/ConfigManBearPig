---
id: 2
status: open
deps: []
links: []
created: 2026-12-18T03:18:00Z
updated: 2026-12-19T02:49:31Z
type: task
priority: 2
---

# Expand linked-server and SQL impersonation test coverage

## Current coverage

The MSSQL lab check collected a catalog through one linked hop and checked
a second hop that looped back to the same server. It also verified individual
server-login and database-user switches and confirmed restoration after a
failed SQL query. Additional tests should exercise chained switches, restricted
logins, and routes that produce different results for the same acting login.

The [three-instance SQL suite](../../openhound-mssql/tests/integration/sql/README.md)
adds a distinct final server and checks both impersonation chains. It uses the
same command locally and in GitHub Actions. Its first full container run is
pending. Docker Engine and Compose are installed in Debian WSL 2 on PS1-DEV.
The VM has 4 GiB of RAM and Debian sees 1.9 GiB, so the three SQL instances
were not started.

The separate [Windows suite](../../openhound-mssql/tests/integration/windows/README.md)
takes a Windows SQL endpoint and an optional existing route. In the lab, it
verified a fixed SQL login mapping through two Windows hops, the NTLM route
returning anonymous logon and stopping sign-ins, and an EPA measurement with no
SQL login. Direct Kerberos and a named SQL service account check also passed.
The approved temporary link fixture was removed. Successful Windows Kerberos
delegation also passed on the existing PS1-SEC to PS1-DB link. The lab
configuration permits PS1-SEC to delegate to PS1-DB's SQL service and remains
available for repeat checks.

## Desired outcome

- **Unit tests.** Prove that local inventory, direct expansion, crawling, and
  each impersonation option behave as selected. Cover alternate routes to
  the same server and login in both success-first and failure-first order,
  plus cycles, scope, and time limits. Verify that an unchecked link keeps
  its unknown privileges and produces no administrative relationship.
- **Integration tests.** Verify a routed catalog read across two hops, both
  forms of chained impersonation, a denied switch, and a link reachable
  only after login impersonation. Check that database users stay in their
  database, including when a name repeats across databases or the starting
  login lacks server-login impersonation rights. Exercise the combined
  options and verify that success and failure both restore the prior identity.
- **Evidence and cleanup.** Check the actual server and login, saved query
  outcomes, and graph ownership. Record any unsupported provider behavior
  and verify removal of temporary database objects and link mappings after
  the live checks.

Put the tests under `tests/unit/` and `tests/integration/` in the MSSQL
repository. Lab changes require separate approval of the setup and cleanup.
See the [recursive collection plan](../../openhound-mssql/docs/plans/2026-10-22-recursive-sql-collection.md)
and [proposed impersonation fixture](../../openhound-mssql/docs/plans/2026-12-17-impersonation-lab-acceptance.md).
