# SCCM_HasClient

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_Site | SCCM_HasClient | SCCM_ClientDevice |

Associates a client device with its SCCM site. Confirmed device records supply the site code. Possible clients inferred from CmRcService have separately marked assumed provenance.

## Example and rule

Distinguish confirmed placement from inferred placement. The site association alone proves neither a usable deployment nor an execution event. Review the recorded site assignment and source evidence.

## Composition and remediation

```mermaid
flowchart LR
    A["PS1 / SCCM_Site"] -->|SCCM_HasClient| B["Client1 / SCCM_ClientDevice"]
    B -->|SCCM_SameHostAs| C["Client1 / Computer"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The management association comes from the client record's site code, or from the documented possible-client inference. The host match uses separate SID evidence and is optional. Review actual site placement and the assumed flag.

**Rejected inference.** An unrelated site's discovery of the AD computer does not make it that site's client.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An unrelated site's discovery of the AD computer does not make it that site's client."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5827)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
