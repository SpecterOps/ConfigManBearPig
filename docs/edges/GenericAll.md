# GenericAll

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | GenericAll | Container |
| Computer | GenericAll | Container |
| Group | GenericAll | Container |

The collector contributes AD ACL evidence for full control of the System Management container.

## Example and rule

Review the recorded trustee, ACE and container. Control of this AD object is distinct from SCCM administrator authority.

## Composition and remediation

```mermaid
flowchart LR
    A["Operations / Group"] -->|GenericAll| B["System Management / Container"]
    U["Alice / User"] -->|MemberOf| A
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The container GUID and trustee SID identify the ACL entry that the collector observed. The membership link is separate evidence for Alice's route into the trustee group. Review the actual ACL and membership boundaries before remediation.

**Rejected inference.** An ACL on a different container does not establish this edge.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An ACL on a different container does not establish this edge."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L2870)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
