# MSSQL_MemberOf

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_Login | MSSQL_MemberOf | MSSQL_ServerRole |
| MSSQL_DatabaseUser | MSSQL_MemberOf | MSSQL_DatabaseRole |

The collector contributes site SQL login membership in sysadmin and database user membership in db_owner.

## Example and rule

Review the exact role, member and instance or database. Preserve evidence confidence, and assess independent grants separately before removing a membership.

## Composition and remediation

```mermaid
flowchart LR
    A["Site login / MSSQL_Login"] -->|MSSQL_MemberOf| B["sysadmin / MSSQL_ServerRole"]
    B -->|MSSQL_ControlServer| S["Site SQL instance / MSSQL_Server"]
    S -->|MSSQL_Contains| A
    S -->|MSSQL_Contains| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** This instance example shows the login and role under the same instance. The database-user variant instead uses the actual database user and db_owner from the same database. Review the originating membership and other sufficient grants.

**Rejected inference.** A member in one instance or database cannot inherit a different same-named role.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A member in one instance or database cannot inherit a different same-named role."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5311)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
