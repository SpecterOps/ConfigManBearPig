# SCCM_SameHostAs

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Computer | SCCM_SameHostAs | SCCM_ClientDevice |
| SCCM_ClientDevice | SCCM_SameHostAs | Computer |

Pairs the SCCM client with the AD computer using the client's AD SID. The collector emits both directions and carries possible-client assumptions.

## Example and rule

Check duplicate or reinstalled client records and reject a name-only match. A missing correlation leaves an independently verified SCCM client route intact.

## Composition and remediation

```mermaid
flowchart LR
    A["Client1 / Computer"] -->|SCCM_SameHostAs| B["Client1 / SCCM_ClientDevice"]
    B -->|SCCM_SameHostAs| A
    C["PS1 / SCCM_Site"] -->|SCCM_HasClient| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The client record's AD SID identifies the matching Computer. Site placement adds context and is not used as identity proof. Check reused names, duplicates and the inferred-client provenance before relying on the bridge.

**Rejected inference.** A matching hostname with a different AD SID does not prove identity.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A matching hostname with a different AD SID does not prove identity."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5095)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
