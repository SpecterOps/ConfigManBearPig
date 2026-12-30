# HasSession

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Computer | HasSession | User |

The collector contributes user-on-computer evidence from its session-related sources. The current calculation also uses SCCM and SQL evidence in some cases.

## Example and rule

Read the collection source before treating a path as a measured interactive session. An inferred service or user association has a different evidentiary basis. Review direct endpoint evidence before remediation.

## Composition and remediation

```mermaid
flowchart LR
    A["SQL host / Computer"] -->|HasSession| B["SQL service identity / User"]
    A -->|MSSQL_HostFor| S["Site SQL instance / MSSQL_Server"]
    B -. "MSSQL_ServiceAccountFor" .-> S
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The illustrated SQL-derived route uses the recorded service identity and host association. A Remote Registry route instead uses its own logged-on-user observation and resolved SIDs. If both sources exist, preserve their distinct meanings. Review the live session or the service configuration according to the evidence.

**Rejected inference.** A service identity alone does not establish an interactive logon.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A service identity alone does not establish an interactive logon."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4864)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
