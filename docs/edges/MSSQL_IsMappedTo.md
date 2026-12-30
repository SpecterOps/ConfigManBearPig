# MSSQL_IsMappedTo

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_Login | MSSQL_IsMappedTo | MSSQL_DatabaseUser |

The collector connects a SQL login to the corresponding database user in the site database.

## Example and rule

Review the individual mapping and database role membership. A mapping for one database does not supply rights in another.

## Composition and remediation

```mermaid
flowchart LR
    A["Site login / MSSQL_Login"] -->|MSSQL_IsMappedTo| B["CM_PS1 user / MSSQL_DatabaseUser"]
    D["CM_PS1 / MSSQL_Database"] -->|MSSQL_Contains| B
    B -->|MSSQL_MemberOf| R["db_owner / MSSQL_DatabaseRole"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The database-user record ties this login to the database. Its own role memberships explain access. Review the mapping and membership independently.

**Rejected inference.** A database user with a similar name in a different database cannot be substituted.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A database user with a similar name in a different database cannot be substituted."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5311)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
