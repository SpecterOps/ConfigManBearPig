# MSSQL_Database

**Status.** Current collector output for SCCM site databases. Kind defined by
the bundled MSSQL schema.

**What it represents.** The database a site uses, commonly `CM_<site code>`.
The collector identifies it by SQL instance and database name. It builds the
associated SQL objects from SCCM topology and records when the underlying
database association is inferred. This is separate from reading SQL permissions.

## Why this node exists

Database authority and instance authority are different. The site database is
the particular SQL object through which the collector models an SCCM
administrative consequence. A server can host other databases that provide no
such evidence for that site.

```mermaid
flowchart LR
    R["db_owner: MSSQL_DatabaseRole"] -->|MSSQL_ControlDB| D["CM_PS1: MSSQL_Database"]
    D -->|SCCM_AssignFullControl| S["PS1: SCCM_Site"]
```

The diagram uses the selected future SCCM edge name. The current collector
emits `SCCM_AssignAllPermissions` for this database-to-site route.

## Alternatives

- **Point the SCCM action directly at the SQL server.** This hides the database
  that connects the route to the site and can make database-specific authority
  look like server-wide authority.
- **Identify a database by name alone.** The same name can appear on separate
  SQL instances. Check the association with the actual site.
- **Build a database node for every discovered instance.** The collector needs
  evidence of the site database before building these SCCM-linked objects.

**What to verify.** Check the SQL instance, database name, site code, and source
of their association. Treat inferred associations as such when reviewing the
path. [Model](../../src/openhound_sccm/models/mssql_database.py) ·
[Database construction](../../src/openhound_sccm/transforms.py#L4350) ·
[Database-to-site case](../edges/SCCM_AssignFullControl.md#case-an-sccm-site-mssql_database)
