# SCCM_CoerceAndRelayToSMB

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Group | SCCM_CoerceAndRelayToSMB | Computer |

Models an assumption-based risk from a domain Authenticated Users group to a site system. The collector uses site-server topology, NTLM conditions and target SMB signing evidence.

## Example and rule

Review the victim and target evidence together. Confirm target SMB signing requirements and investigate any host where the check was incomplete.

## Composition and remediation

```mermaid
flowchart LR
    A["Authenticated Users / Group"] -->|SCCM_CoerceAndRelayToSMB| B["Site system / Computer"]
    V["Site server / Computer"] -->|SCCM_LocalAdminRequired| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Show the actual site-server victim and site-system target. The site-system roles, signing observation, NTLM evidence and assumed basis are properties. The local-admin edge in this example has the same site relationship and supplies context. Review the target's signing policy and the site-server's rights.

**Rejected inference.** A target requiring SMB signing does not support this exposure.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A target requiring SMB signing does not support this exposure."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5657)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
