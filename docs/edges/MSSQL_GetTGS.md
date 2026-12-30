# MSSQL_GetTGS

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | MSSQL_GetTGS | MSSQL_Login |
| Computer | MSSQL_GetTGS | MSSQL_Login |

The collector links a resolved SQL service-account principal to logins in the associated site SQL instance using its service-account evidence.

## Example and rule

Keep the exact instance and login together and preserve inference markers. The edge represents a modeled capability and records no issued ticket.

## Composition and remediation

```mermaid
flowchart LR
    A["SQL service account / User"] -->|MSSQL_GetTGS| B["Site login / MSSQL_Login"]
    A -. "MSSQL_ServiceAccountFor" .-> S["Site SQL instance / MSSQL_Server"]
    S -->|MSSQL_Contains| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Keep account resolution, instance, login and confidence paired. ServiceAccountFor is optional support when emitted for the same account. Review the service account and affected login rather than treating the edge as an issued ticket.

**Rejected inference.** A login on another instance cannot be supplied by this association.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A login on another instance cannot be supplied by this association."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5346)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
