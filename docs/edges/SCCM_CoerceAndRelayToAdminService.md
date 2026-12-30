# SCCM_CoerceAndRelayToAdminService

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Group | SCCM_CoerceAndRelayToAdminService | SCCM_Site |

Models an assumption-based risk from a domain Authenticated Users group to a site. The collector pairs a site server and eligible AdminService Provider.

## Example and rule

Review NTLM and topology evidence for the specific pair, retain assumption provenance, and distinguish the modeled exposure from a successful relay. Remediate the Provider's acceptance of relayed authentication.

## Composition and remediation

```mermaid
flowchart LR
    A["Authenticated Users / Group"] -->|SCCM_CoerceAndRelayToAdminService| B["PS1 / SCCM_Site"]
    P["Eligible SMS Provider / Computer"] -->|SCCM_AssignAllPermissions| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Keep the actual site-server victim and Provider target pair, the target's inbound NTLM evidence, eligible site and assumption on the selected edge. The Provider's separately modeled assignment path gives context. It is not a substitute for the recorded pair. Review Provider authentication configuration and site-server exposure.

**Rejected inference.** A Provider that blocks the relevant NTLM traffic does not support this exposure.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A Provider that blocks the relevant NTLM traffic does not support this exposure."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5497)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
