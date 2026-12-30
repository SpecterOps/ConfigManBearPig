# SCCM_ModifyRole

Status: selected design reference. Authority checks, source coverage and final
schema still require review. This document does not authorize implementation.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_ModifyRole | SCCM_SecurityRole |
| Group | SCCM_ModifyRole | SCCM_SecurityRole |
| Computer | SCCM_ModifyRole | SCCM_SecurityRole |

Traversable to the verified editable custom role so BloodHound can find reachable
role definitions. The path ends at the role. Calculate execution and delegation
consequences separately for the actor and their usable assignments. Verify each
native principal combination.

## Example and rule

- Alice holds a custom Role Editor role containing Security Roles Modify over
  Default object scope and an empty device collection. This is an SCCM role,
  not an AD group. Assume her authority to edit the target role is verified.
- Bob separately holds a custom Support Operator role over Default and
  Workstations. Workstations contains Client1 and Client2. Alice has no membership
  or other usable assignment through Bob's administrator record.
- Support Operator is editable, and Alice can change its definition even though
  it is not assigned to her.

**Rule:** draw the traversable SCCM_ModifyRole edge from Alice to Support
Operator even when Alice does not hold that role. The selected edge expresses
definition control. Bob's identity and Workstations assignment are separate.

Alice may separately obtain execution by changing a role she can use, such as
her own Role Editor role. Calculate that consequence independently from its
actual boundaries; do not infer that Alice has no other attack path. The names
and two-user layout here are illustrative. Saved research demonstrated editing
custom definitions and using an actor-held role to obtain new execution rights.

## Proposed paths, Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_ModifyRole| R["Support Operator: SCCM_SecurityRole; custom"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    B["Bob: User"] -->|SCCM_IsMappedTo| BU["Bob: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Alice's grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> ER["Role Editor: SCCM_SecurityRole; grants Security Roles Modify"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> E["Empty editor collection: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> W["Workstations: SCCM_Collection"]
    GA -. "SCCM_Contains" .-> SC["Default: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> SC
    W -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    W -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 3,7,9 stroke:#1565c0,color:#1565c0,stroke-width:2px
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

- Dotted arrows are informational assignments and grant components.
- Solid arrows are traversable. Green marks the selected path to the editable role.
- Blue identifies Alice's source grant associations to review for remediation.
- Red in rejected diagrams marks unsupported traversal.

Unmodeled supporting facts: the actual Security Roles Modify operation, native
accessibility of the custom target definition, and verified principal mappings.
Remove or restrict Alice's modification permission to address definition control;
removing Bob's assignment alone does not remove Alice's ability to edit the role.
Check independent editing grants and the effect on other role holders.

## Rejected alternative: traverse the shared definition into Bob's boundary

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_ModifyRole| R["Support Operator: SCCM_SecurityRole"]
    R -->|"Use Bob's assignment: rejected"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:2px
```

Editing a definition does not make Alice its holder or supply Bob's assignment.
Even filtering to roles Alice also holds fails when different holders have
different boundaries; see the [full comparison](../proposals/2026-12-08-permission-edge-review.md#rejected-layout-traverse-the-shared-role-and-all-holders-boundaries).

## Considered alternative: show only usable consequences

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndRunStatusFilter| P["Actual executing site-server Computer"]
```

This can describe a separately complete route but omits the definition-control
fact and roles editable without usable execution consequences. Retain both the
informational fact and independently calculated consequences. The diagram assumes
the site route is verified; its existence is not inferred from Bob's role.

Summarizing obtainable unrestricted administration does not replace this
the path to the editable definition. The
[selected role-edit summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
keeps its source grants and editable-role support visible in Composition while
suppressing only execution edges supported solely by the same broad proof.

Editing the role's operations is different from changing an administrator's
assigned roles, collections or security scopes. The
[selected unrestricted role-edit summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
requires the necessary collection/scope boundaries already assigned. A separate
verified administrative-user change is needed when those assignments must expand.
The [three FullControl names are selected](../proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits).
Before adding any outgoing edge from a role, verify its consequence for every
way an actor can reach the role, including site takeover via SCCM_Controls.

## Before drawing the path

- Verify the source's real identity and applicable role-editing authority.
- Verify the destination is an accessible custom role, not an immutable built-in.
- Retain editing facts for roles held only by other administrators.
- Preserve the editor's actual assignments when calculating usable consequences.
- Do not equate Security Roles Create with permission to assign or use a new role.
- Retain actor-specific proof and re-evaluate after permission changes.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Edit a role assigned only to Bob | [Example](#example-and-rule) and [Composition](#proposed-paths-composition-and-remediation) |
| Shared role or unrelated holder | [Rejected traversal](#rejected-alternative-traverse-the-shared-definition-into-bobs-boundary) |
| Omit definition-control evidence | [Consequences-only alternative](#considered-alternative-show-only-usable-consequences) |
| Obtain execution through usable assignments | [Selected consequences](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences) |

Evidence: [definition editing and site execution](../research/sccm-execution-permissions.md#what-could-grant-access)
and the [focused package role-editing experiment](../research/2026-12-17-role-modification-deploy-versus-hijack.md).
Verify direct/group/computer entries, unrelated holders, immutable roles,
incomplete reads and actual Composition rendering before implementation.
