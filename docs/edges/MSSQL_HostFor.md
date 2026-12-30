# MSSQL_HostFor

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Computer | MSSQL_HostFor | MSSQL_Server |

The collector links a resolved host computer SID to a SQL instance it hosts.

## Example and rule

Require the actual host node and instance identity. This is host placement. The graph has a separate edge for the SQL-to-host direction.

## Composition and remediation

```mermaid
flowchart LR
    A["SQL host / Computer"] -->|MSSQL_HostFor| B["Site SQL instance / MSSQL_Server"]
    B -->|MSSQL_Contains| D["CM_PS1 / MSSQL_Database"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Host SID and SQL instance identity establish the association. Database containment identifies which discovered database is relevant. Review the host resolution and source instance details.

**Rejected inference.** An unresolved hostname does not establish a host SID.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An unresolved hostname does not establish a host SID."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5225)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
