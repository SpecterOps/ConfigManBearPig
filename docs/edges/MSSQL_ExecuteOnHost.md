# MSSQL_ExecuteOnHost

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_Server | MSSQL_ExecuteOnHost | Computer |

The collector contributes the potential control path from a SQL instance to its resolved host.

## Example and rule

Review the SQL control path, host association and execution context. The graph edge represents modeled authority and records no observed command execution.

## Composition and remediation

```mermaid
flowchart LR
    A["Site SQL instance / MSSQL_Server"] -->|MSSQL_ExecuteOnHost| B["SQL host / Computer"]
    B -->|MSSQL_HostFor| A
    R["sysadmin / MSSQL_ServerRole"] -->|MSSQL_ControlServer| A
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The host association identifies the destination. The upstream SQL control edge illustrates how a principal might reach the instance. Review that separate control proof and the service's execution context.

**Rejected inference.** Control over an unrelated instance cannot supply this host route.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>Control over an unrelated instance cannot supply this host route."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5225)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
