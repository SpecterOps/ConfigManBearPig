# MSSQL_DatabaseRole

**Status.** Current collector output. The SCCM collector emits the fixed
`db_owner` role for the site databases it models.

**What it represents.** A role defined within one SQL database. The node ID
names the role and database. Its SCCM-related members are based on the database
users constructed from the site topology.

## Why this node exists

The role groups the database users that can control a particular site database.
It preserves the difference between permission to control that database and
permission on the entire SQL Server instance.

```mermaid
flowchart LR
    U["Site database identity: MSSQL_DatabaseUser"] -->|MSSQL_MemberOf| R["db_owner: MSSQL_DatabaseRole"]
    R -->|MSSQL_ControlDB| D["CM_PS1: MSSQL_Database"]
```

## Alternatives

- **Put database control directly on the instance login.** The path would skip
  the database user and role that explain the control relationship.
- **Treat `db_owner` as a server role.** A database role's boundary is its own
  database. It cannot stand in for an instance-level permission.
- **Use one `db_owner` node for the instance.** Each database can have different
  members. Separate role IDs keep those paths apart.

**What to verify.** Check the database ID, role membership evidence, and whether
the site database itself was inferred. [Model](../../src/openhound_sccm/models/mssql_database_role.py) ·
[Role construction](../../src/openhound_sccm/transforms.py#L4533) ·
[Database control](../edges/MSSQL_ControlDB.md)
