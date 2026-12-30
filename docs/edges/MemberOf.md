# MemberOf

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | MemberOf | Group |
| Computer | MemberOf | Group |
| Group | MemberOf | Group |

The collector contributes AD membership evidence, including the direct nested-group links used by the System Management container path.

## Example and rule

Verify each immediate membership from its own AD evidence. Collection membership uses SCCM_HasMember. Group reachability does not establish separate actor-specific SCCM rights.

## Composition and remediation

```mermaid
flowchart LR
    A["Alice / User"] -->|MemberOf| B["Operations / Group"]
    B -->|MemberOf| G["SCCM Delegators / Group"]
    G -->|SCCM_IsMappedTo| R["Group SCCM_AdminUser"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
    linkStyle 1 stroke:#1565c0,stroke-width:2px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Verify each immediate parent group. Alice reaches the SCCM administrator record through both memberships in this example. Review the actual membership that grants access. For a separate System Management ACL route, retain the complete group chain and the recorded ACL.

**Rejected inference.** Display names or membership in another group do not establish either link.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>Display names or membership in another group do not establish either link."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4808)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
