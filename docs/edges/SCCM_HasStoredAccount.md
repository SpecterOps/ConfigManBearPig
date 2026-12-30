# SCCM_HasStoredAccount

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_Site | SCCM_HasStoredAccount | User |
| SCCM_Site | SCCM_HasStoredAccount | Group |

Connects a site to a resolved account referenced by an SCCM reserved-account record. The collector uses the stored record's site code and resolved object SID.

## Example and rule

Confirm that the account resolves and review the stored-account purpose and access boundary. This edge does not show that plaintext credentials were collected or that a recovery operation succeeded.

## Composition and remediation

```mermaid
flowchart LR
    A["PS1 / SCCM_Site"] -->|SCCM_HasStoredAccount| B["Network access account / User"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The reserved-account record supplies the site code, account category and resolved AD SID. These are collection facts rather than a credential node. Review whether the stored account is still required, its privileges and where it is reused.

**Rejected inference.** An unresolved account name or an unrelated site's record cannot support this edge.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An unresolved account name or an unrelated site's record cannot support this edge."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4934)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
