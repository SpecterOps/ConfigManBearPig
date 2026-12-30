# MSSQL_ControlDB

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_DatabaseRole | MSSQL_ControlDB | MSSQL_Database |

The collector contributes the db_owner role's control relationship for the associated site database.

## Example and rule

Review role membership and database identity. An inferred database or role must retain its confidence. It does not grant this role authority over another database.

## Composition and remediation

```mermaid
flowchart LR
    A["db_owner / MSSQL_DatabaseRole"] -->|MSSQL_ControlDB| B["CM_PS1 / MSSQL_Database"]
    B -->|MSSQL_Contains| A
    U["Site database user / MSSQL_DatabaseUser"] -->|MSSQL_MemberOf| A
    S["Site SQL instance / MSSQL_Server"] -->|MSSQL_Contains| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The role ID includes the owning database. The membership shows an independent route into that role. Review the user's effective membership and the database's confidence before removing the grant.

**Rejected inference.** The db_owner role for CM_PS1 does not control a different database.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>The db_owner role for CM_PS1 does not control a different database."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5225)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
