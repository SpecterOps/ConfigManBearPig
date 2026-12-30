# SCCM_AssignRoleAndRunScript

Status: selected design. The collector does not emit this edge. Source checks,
evidence fields and schema remain for implementation review.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignRoleAndRunScript | SCCM_Collection |
| SCCM_AdminScope | SCCM_AssignRoleAndRunScript | SCCM_ClientDevice |

Traversable when the complete route is verified.
The actor can assign an existing role through native Administrative Users Add
or Modify to a usable identity. The assignment supplies rights for the outcome
below through its verified collection and scope boundaries.

## Example and rule

- Alice holds the SCCM Security Delegator role over Servers and Production Scripts.
  Her Administrative Users Modify permission can change her existing SCCM
  administrator record within those boundaries.
- Assume a verified assignment of the existing Script Operator role to that
  record supplies the required operations. The role definition stays unchanged.
- The acquired rights cover chosen script code and execution on Client1, and verified circumstances satisfy the applicable approval rules. Client2 lacks a complete verified route.
- Bob can read the role and its assignments. He has no established permission
  to assign it or to use Alice’s identity.

**Rule:** draw SCCM_AssignRoleAndRunScript from Alice’s current AdminScope to the
verified target. Keep the actual granting operation, usable recipient and
resulting role and boundaries in the explanation. The assignment is a required step before execution.
The example illustrates the selected design. The saved delegation experiments
demonstrate restricted grants. This exact downstream sequence still needs
verification. Keep the exact native permission and the recipient visible in
Composition. Evaluate the target using the acquired assignment and any
independent rights that the actor retains through the change. The role name
alone supplies no evidence about which targets qualify.

## Proposed path

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignRoleAndRunScript| T["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignRoleAndRunScript| T["Client1: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| U["Alice: SCCM_AdminUser"]
    U -. "SCCM_HasAssignment" .-> G["Current delegation grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Security Delegator: SCCM_SecurityRole"]
    G -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    G -. "SCCM_Contains" .-> O["Production Scripts: SCCM_SecurityScope"]
    C -->|SCCM_HasMember| T
    C -->|SCCM_HasMember| B["Client2: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
    linkStyle 3,5,6 stroke:#1565c0,stroke-width:2px
```

Green highlights traversal and dotted connections show informational evidence.
Blue marks the current grant and boundaries to review. Keep the proposed
assignment, exact role operations, refresh requirements and outcome-specific
evidence in the panel. If the actor already exercised delegation, review the
resulting assignment as well as the grant that enabled it.

## Before drawing the edge

- Verify Administrative Users Modify against an existing usable SCCM record, or
  Add against an existing usable Windows identity with no SCCM record for that
  identity. Keep each complete route and recipient separate in the evidence.
- Verify the permitted resulting role, collection and scope assignments and
  the actor’s ability to use the resulting rights.
- Keep approval and chosen-code control in the same proof. A collection requires complete qualifying coverage. Fixed prepared-script access is insufficient.
- Verify the same claim independently for every actor sharing AdminScope.
- Recalculate after relevant changes and check that imports withdraw obsolete
  relationships.

## Rejected alternative: show the rights as already held

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_RunScript: rejected current-rights claim"| T["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,stroke-width:2px
```

This hides the required assignment. A separate verified route with rights
already held keeps its own proof. Use the respective ModifyRole consequence
when the verified route requires changing role operations instead. A role
held by an unrelated administrator supplies no authority to the actor.

See the [assignment rules and Add case](SCCM_AssignRoleAndDeploy.md),
the [outcome checks](SCCM_RunScript.md)
and the [saved grant study](../research/sccm-execution-permissions.md#what-could-grant-access).
