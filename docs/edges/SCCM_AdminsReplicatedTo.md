# SCCM_AdminsReplicatedTo

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_Site | SCCM_AdminsReplicatedTo | SCCM_Site |

Represents administrative replication inferred from recorded site topology. The collector emits both directions between a CAS and its primary child, and primary to its secondary child.

## Example and rule

Use the actual parent and site types. Secondary to primary and unrelated same-name sites do not qualify. Review the site relationship and grants when explaining propagated authority.

## Composition and remediation

```mermaid
flowchart LR
    A["CAS / SCCM_Site"] -->|SCCM_AdminsReplicatedTo| B["PS1 / SCCM_Site"]
    B -->|SCCM_AdminsReplicatedTo| A
    B -->|SCCM_AdminsReplicatedTo| C["SEC / SCCM_Site"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The recorded parent, site type and hierarchy are properties used to derive these edges. CAS and PS1 are reciprocal. PS1 is the parent of SEC. Review the hierarchy and the source administrator grant when investigating propagated access.

**Rejected inference.** SEC does not get a reverse edge to PS1 merely because PS1 is its parent.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>SEC does not get a reverse edge to PS1 merely because PS1 is its parent."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4582)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
