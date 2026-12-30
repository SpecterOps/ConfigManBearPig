# MSSQL_Contains

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_Server | MSSQL_Contains | MSSQL_ServerRole |
| MSSQL_Server | MSSQL_Contains | MSSQL_Database |
| MSSQL_Server | MSSQL_Contains | MSSQL_Login |
| MSSQL_Database | MSSQL_Contains | MSSQL_DatabaseRole |
| MSSQL_Database | MSSQL_Contains | MSSQL_DatabaseUser |

The collector contributes scoped SQL topology for SCCM, including instance and database accounts and roles.

## Example and rule

Review the actual instance or database identity and confidence. Preserve source confidence on inferred records. Review the specific grant separately when assessing access.

## Composition and remediation

```mermaid
flowchart LR
    A["Site SQL instance / MSSQL_Server"] -->|MSSQL_Contains| B["Site database / MSSQL_Database"]
    B -->|MSSQL_Contains| D["db_owner / MSSQL_DatabaseRole"]
    H["SQL host / Computer"] -->|MSSQL_HostFor| A
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** This instance-to-database example shows the host and a contained role. For the other listed endpoints, verify the owning instance or database ID and actual object record. Review inference markers and grant edges separately.

**Rejected inference.** A database or login on a different instance does not belong under this instance.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A database or login on a different instance does not belong under this instance."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5225)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
