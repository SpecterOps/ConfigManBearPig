# MSSQL_ServiceAccountFor

This reference describes the collector's current output. The current edge kind
is informational and non-traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | MSSQL_ServiceAccountFor | MSSQL_Server |
| Computer | MSSQL_ServiceAccountFor | MSSQL_Server |

The collector associates a resolved service-account principal with the SCCM SQL instance. Depending on source, evidence comes from site data or an MSSQLSvc SPN association.

## Example and rule

Verify the account and instance and preserve SPN-only provenance. An SPN association should not be described as independent proof of the running process identity.

## Composition and remediation

```mermaid
flowchart LR
    A["SQL service account / User"] -. "MSSQL_ServiceAccountFor" .-> B["Site SQL instance / MSSQL_Server"]
    H["SQL host / Computer"] -->|MSSQL_HostFor| B
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Keep the service account SID, source configuration or SPN association, and exact instance together. Host placement explains which computer runs the instance. Review the configured account and SPNs independently if the sources disagree.

**Rejected inference.** An SPN for another instance supplies no evidence for this one.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An SPN for another instance supplies no evidence for this one."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5346)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
