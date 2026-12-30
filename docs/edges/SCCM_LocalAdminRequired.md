# SCCM_LocalAdminRequired

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Computer | SCCM_LocalAdminRequired | Computer |

Models the SCCM site-server requirement for local administrative access to managed site-system computers.

## Example and rule

Review the actual site-system pairing and basis recorded by the collector. It is not a general audit of every direct local Administrators grant.

## Composition and remediation

```mermaid
flowchart LR
    A["PS1-PSS / Computer"] -->|SCCM_LocalAdminRequired| B["PS1-DP / Computer"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The source's site-server role and destination's managed site-system role are recorded for the same eligible site. These are property facts. No intermediate group or host membership is implied by this derivation. Review the target's actual local Administrators membership and which site-server rights the deployment requires.

**Rejected inference.** A site system belonging only to an unrelated site is outside the modeled pairing.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A site system belonging only to an unrelated site is outside the modeled pairing."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5124)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
