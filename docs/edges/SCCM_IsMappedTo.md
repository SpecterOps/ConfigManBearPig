# SCCM_IsMappedTo

This reference describes the collector's current output. The current edge kind
is traversable.

Selected traversal in the permission-based design: retain traversal to the SCCM
administrator record so BloodHound can find reachable administrator records.
Direct Computer support still requires verification.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_IsMappedTo | SCCM_AdminUser |
| Group | SCCM_IsMappedTo | SCCM_AdminUser |
| Computer | SCCM_IsMappedTo | SCCM_AdminUser |

Correlates a Windows principal with its SCCM administrator record. The collector prefers the administrator SID and falls back to a resolved logon name.

## Example and rule

The current Full Administrator path traverses this mapping to reach the SCCM
administrator record, then follows its role-based edge to a device. The current
site-wide permissions path also starts at the administrator record. Keep those
paths working until the calculated replacements are available. In the proposed
design, the verified Windows principal enters `SCCM_AdminScope` directly via
[SCCM_HasEffectiveAccess](SCCM_HasEffectiveAccess.md). The mapping remains visible
in Composition and remains an attack-path endpoint for the administrator record.
A group member can exercise applicable group grants. Editing the record requires
separate authority. Keep the mapping directed from the Windows principal to the
SCCM record and keep grant links informational. A verified machine account would
enter AdminScope in the same way. Control of an eligible SMS
Provider host uses [SCCM_AssignFullControl](SCCM_AssignFullControl.md#case-an-sms-provider-computer)
directly from the computer to the site.

Verify the SID, hierarchy and actual principal kind. A matching display name alone can conflate accounts. The record supplies assignment evidence. Calculated access enters AdminScope through SCCM_HasEffectiveAccess.

## Composition and remediation

```mermaid
flowchart LR
    A["Alice / User"] -->|SCCM_IsMappedTo| B["Alice / SCCM_AdminUser"]
    B -. "SCCM_HasAssignment" .-> G["Alice's grant / SCCM_RoleAssignment"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The source proof is the administrator record's SID or an independently resolved logon name in the correct hierarchy. The dotted assignment shows where to look for grants in the selected design. Review the native principal mapping and the actual assignments before changing access.

**Rejected inference.** Bob's matching display name would not establish this mapping.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>Bob's matching display name would not establish this mapping."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4681)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
