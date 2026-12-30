# MSSQL_DatabaseUser

**Status.** Current collector output for the SCCM site databases it models.
Kind defined by the bundled MSSQL schema.

**What it represents.** The database-level identity associated with an inferred
SQL login in a specific SCCM site database. The node ID combines the login name
and database ID. The collector uses the same-instance SCCM topology to build
the mapping.

## Why this node exists

The instance login explains entry into SQL. The database user explains which
identity holds permissions inside this database. Showing both keeps the route
to the site database attributable to the correct login, database, and role.

```mermaid
flowchart LR
    L["Instance login: MSSQL_Login"] -->|MSSQL_IsMappedTo| U["CM_PS1 identity: MSSQL_DatabaseUser"]
    U -->|MSSQL_MemberOf| R["CM_PS1 db_owner: MSSQL_DatabaseRole"]
```

## Alternatives

- **Reuse the login node as the user in every database.** That hides which
  database has the user and can mix memberships across databases.
- **Use an AD `User` or `Computer` node for the database identity.** SQL database
  permissions apply within SQL. The database user is a separate record even
  when its name looks like the Windows account's name.
- **Map a login to every database the server might host.** This collector only
  models the SCCM site database relationships it can support.

**What to verify.** Check that the login and database are on the same instance,
and distinguish the inferred mapping from permissions read directly from SQL.
[Model](../../src/openhound_sccm/models/mssql_database_user.py) ·
[Mapping edge](../edges/MSSQL_IsMappedTo.md)
