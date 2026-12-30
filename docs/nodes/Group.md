# Group

**Status.** Current collector output. Native BloodHound AD kind.

**What it represents.** An AD group seen in SCCM data or used as a verified
relationship endpoint. A group can have its own SCCM administrator record.
The collector also adds a domain-qualified `Authenticated Users` node when
needed for an emitted relay relationship. The seeded node alone establishes
no member list.

## Why this node exists

One SCCM grant can belong to a group and apply to many people through verified
AD membership. Showing the group preserves what can change access: removing an
individual member and removing the group's SCCM grant have different effects.

```mermaid
flowchart LR
    A["Alice: User"] -->|MemberOf| G["Application Authors: Group"]
    G -->|SCCM_IsMappedTo| R["Application Authors: SCCM_AdminUser"]
```

## Alternatives

- **Copy the group's grant into an assignment for every member.** There is one
  group-owned grant to remove. Copies hide that shared source and can give each
  person a misleading administrator record.
- **Combine the private permissions of all group members on the group.** Another
  member could follow a path that depends on permissions Alice holds separately.
- **Create synthetic nodes for every well-known group.** Add a node when the
  collector has a relationship that needs it. A list of seeded groups cannot
  stand in for an AD membership collection.

**What to verify.** Check the domain and resolved SID or well-known group key.
Use verified membership chains for inheritance, including when nested groups
contribute different parts of an action. [Model](../../src/openhound_sccm/models/group.py) ·
[Seeded groups](../../README.md#seed-principals-what-this-collector-creates-vs-what-it-expects-from-ad-collection) ·
[MemberOf edge](../edges/MemberOf.md)
