# SCCM_RoleAssignment

**Status.** Selected permission design. The source records and exact identity
rules still need verification.

**What it represents.** One grant from a particular `SCCM_AdminUser` record.
It keeps the role and its assigned collections and security scopes together.
The node owner is the source administrator record, which can represent a group.

## Why this node was chosen

Alice and Bob can have separate grants with the same role, collection, and
security scope. If an administrator removes Alice's grant, Bob keeps his. Separate
assignment nodes let Composition show those separate changes. If Alice and Bob
both inherit one group grant, show the same group-owned assignment in both
explanations.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. SCCM_HasAssignment .-> GA["Alice's grant: SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. SCCM_HasAssignment .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. SCCM_Contains .-> R["Application Author: SCCM_SecurityRole"]
    GB -. SCCM_Contains .-> R
    GA -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    GB -. SCCM_Contains .-> C
    GA -. SCCM_Contains .-> S["Production Apps: SCCM_SecurityScope"]
    GB -. SCCM_Contains .-> S
    linkStyle 0 stroke:#1565c0,stroke-width:2px
```

Blue marks Alice's grant as the change to review. The shared role, collection,
and scope are still used by Bob's assignment.

## Alternatives

- **Put the assignment details on direct relationships.** Labels or properties
  can preserve the facts, but the viewer has to match the same grant across
  role, collection, and scope links. The node keeps those parts together.
- **Share one assignment node across owners when the contents match.** Removing
  one grant would appear to change both. The component nodes can still be shared.
- **Give the assignment outgoing attack paths.** It is source evidence. The
  complete action can require other grants, rules, or device conditions.

**What to verify.** Include the owner in the ID and verify how SCCM groups the
grant's parts. Do not invent a native grant ID or assume a flat list of roles,
collections, and scopes is one grant. [Selected layout](../proposals/2026-12-08-permission-edge-review.md#selected-role-assignment-nodes) ·
[Grant ownership edge](../edges/SCCM_HasAssignment.md) ·
[Grant component edges](../edges/SCCM_Contains.md)
