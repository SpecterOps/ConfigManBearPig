# MSSQL_Login

**Status.** Current collector output for the SCCM-linked SQL instances it models.
Kind defined by the bundled MSSQL schema.

**What it represents.** A login on one SQL Server instance. This collector
builds Windows computer-account logins from SCCM infrastructure relationships.
The login ID includes the account name and instance ID. The records describe
authority inferred from the site topology rather than a live SQL login inventory.

## Why this node exists

The same Windows computer can have logins on several instances. Role membership
and database-user mappings belong to a specific SQL instance. The login node
shows where the Windows identity enters SQL and where instance permissions apply.

```mermaid
flowchart LR
    H["SCCM computer: Computer"] -->|MSSQL_HasLogin| L["Windows login on this instance: MSSQL_Login"]
    L -->|MSSQL_MemberOf| R["sysadmin on this instance: MSSQL_ServerRole"]
```

## Alternatives

- **Attach SQL roles directly to the AD computer.** The graph would lose which
  SQL login and instance support each membership.
- **Use the database user as the login.** A login is at the instance level. A
  database user describes access inside one database.
- **Build a login for each computer seen near the SQL server.** Infrastructure
  placement alone cannot identify a SQL principal. Use the documented site-role
  relationship, including the parent-primary rule for a verified secondary site.

**What to verify.** Check the actual computer account, SQL instance, site type,
and topology that support the inferred login. [Model](../../src/openhound_sccm/models/mssql_login.py) ·
[Login construction](../../src/openhound_sccm/transforms.py#L4378) ·
[Login edge](../edges/MSSQL_HasLogin.md)
