# MSSQL_ServerRole

**Status.** Current collector output. The SCCM collector emits the fixed
`sysadmin` role for the SCCM-linked instances it models.

**What it represents.** A SQL role for a particular instance. For example,
`sysadmin` on the PS1 SQL instance has its own node and member logins. The ID
contains the role name and the instance ID.

## Why this node exists

Path reviewers can see both the login's role membership and the authority
granted by the role. That identifies the role membership to verify or change
when investigating the source of server control.

```mermaid
flowchart LR
    L["SQL login: MSSQL_Login"] -->|MSSQL_MemberOf| R["sysadmin: MSSQL_ServerRole"]
    R -->|MSSQL_ControlServer| S["SQL instance: MSSQL_Server"]
```

## Alternatives

- **Put a direct control edge on every login.** A proven direct edge can show
  reachability, but it hides which shared role membership explains the access.
- **Create one global `sysadmin` node.** The same role name across instances
  cannot justify following one instance's authority into another.
- **Combine server and database roles.** `sysadmin` and `db_owner` have different
  scopes and different relationships to review.

**What to verify.** Match the role and each login to the same instance. The
collector's SCCM topology-based role memberships should be verified against the
actual SQL permissions before changing access. [Model](../../src/openhound_sccm/models/mssql_server_role.py) ·
[Role construction](../../src/openhound_sccm/transforms.py#L4507) ·
[Server control](../edges/MSSQL_ControlServer.md)
