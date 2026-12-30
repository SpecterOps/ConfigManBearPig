# SCCM_SecurityRole

**Status.** Current collector output. The new design keeps this kind as a
reachable endpoint for verified role editing and site control.

**What it represents.** A built-in or custom SCCM role definition. It lists
operations such as the ability to create applications or modify a security
role. The node ID uses the role ID and hierarchy root. The assignment carries
the boundaries for a particular holder of the role.

## Why this node exists

More than one grant can use the same role. Reviewers need to see which
definition grants the operation and, for a custom role, who can edit that
definition. Issuing or removing an assignment has a different effect from
changing the shared role.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_ModifyRole| R["Support Operator: SCCM_SecurityRole"]
    B["Bob's grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> R
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

## Alternatives

- **Store only a role name on each assignment.** The reviewer loses the shared
  definition as an object and cannot find paths to edit it.
- **Use the role as a shortcut to a member's devices.** Alice may edit the role
  while Bob alone holds its Workstations grant. A shared outgoing device path
  would mix those different boundaries.
- **Give every holder the same action based on a built-in role name.** Each
  assignment can be restricted. Calculate what the actor can actually use.

**What to verify.** Check the definition, built-in versus custom status, and
the applicable grants and boundaries. The selected role-edit path ends at the
editable definition. Verify any proposed outgoing path against every way to
reach the role. [Model](../../src/openhound_sccm/models/sccm_security_role.py) ·
[Role modification](../edges/SCCM_ModifyRole.md)
