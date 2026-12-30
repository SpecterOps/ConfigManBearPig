# SCCM_AssignRoleAndDeploy

Status: selected design; unimplemented. The owner selected this consequence for
deployment obtainable through a permitted administrator assignment change. Exact
source checks, evidence fields and schema still require review. The collector
does not assign roles or execute code to establish the edge.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | SCCM_Collection |
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | User |

Traversable calculated consequence: a verified assignment of an existing role
to an identity the actor can use supplies the permissions for a complete
chosen-code deployment route. No role-definition edit is assumed. AssignRole is
an action description; native Administrative Users Add/Modify must be checked.

## Example and rule

- Alice holds a custom Security Delegator role with Administrative Users Modify
  over Servers and Production Apps. Her own SCCM administrator record exists.
  She has no independently established Security Roles Modify authority.
- Assume a permitted change can assign an existing Full Administrator role to
  Alice's record within those same restricted boundaries. Its actual operation
  list supplies the required application code-control and deployment rights;
  the role name alone is not the proof.
- Servers contains Client1 and Client2, and both satisfy the application route's
  delivery, execution identity and event requirements. Bob has only Read and no
  independently sufficient assignment-to-execution route.

**Rule:** Alice's current AdminScope receives SCCM_AssignRoleAndDeploy to Servers.
The role definition is unchanged. The restricted result does not establish
site-wide FullControl, and no extra collection or scope is inferred.

Record the granting operation, actual permitted assignment, recipient identity,
existing role definition and complete deployment mechanism. Application,
baseline, package/program and task-sequence mechanisms share this name when
individually verified, with separate complete proofs. These names and the exact
application sequence are illustrative: saved lab work established restricted
grants, not this entire proposed assignment-to-deployment output.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignRoleAndDeploy| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignRoleAndDeploy| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser; existing usable recipient"]
    AU -. "SCCM_HasAssignment" .-> G["Current delegation grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Security Delegator: SCCM_SecurityRole; Administrative Users Modify"]
    G -. "SCCM_Contains" .-> C
    G -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight the selected calculated path.
- Dotted arrows retain informational current assignment boundaries.
- Blue identifies source delegation associations to review for remediation.
- Red in rejected diagrams marks an unsupported connection.

Unmodeled supporting facts: native Modify authority and permitted grant contents,
the recipient's identity/control, the existing role's actual operations, the
proposed resulting assignment, any permission refresh, and the complete executable
deployment conditions. A future acquired grant is not drawn as a current
SCCM_HasAssignment fact. Retain the chosen existing role's identity in the panel;
no new CanAssign relationship or hypothetical administrator node is introduced.

Remove or restrict the real delegation grant or necessary recipient-control
route, checking independent sufficient routes. If the actor already used the
permission, also review the acquired assignments: removing delegation alone does
not necessarily revoke authority already granted. The collector's graph is a
snapshot, not a record of actions it performed.

## Case: Administrative Users Add without a personal SCCM record

Alice instead inherits Administrative Users Add from the AD Delegation Operators
group. That group's SCCM role is Administrator Creator over Servers and Production
Apps. Her AD identity exists but has no individual SCCM administrator record.
Assume the permitted Add can create that record with sufficient existing-role
assignments within the actual granting boundaries. All deployment checks still apply.

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignRoleAndDeploy| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|MemberOf| DG["Delegation Operators: Group"]
    DG -->|SCCM_IsMappedTo| GU["Group-backed SCCM_AdminUser"]
    GU -. "SCCM_HasAssignment" .-> AG["Current Add grant: SCCM_RoleAssignment"]
    AG -. "SCCM_Contains" .-> AR["Administrator Creator: SCCM_SecurityRole; Administrative Users Add"]
    AG -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    AG -. "SCCM_Contains" .-> C
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4,6,8,9 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

This starts with Alice's current inherited authority and does not invent a
pre-existing personal SCCM record. Add cannot overwrite an existing record or
create an AD identity. If Alice already has a personal record, establish another
existing usable identity/new-entry route instead; do not assume control of an
unrelated account. The new record and proposed assignment remain future actions,
not current graph facts. Removing group membership or its delegation grant can
break this route while other memberships or grants may survive.

## Destination and complete-route cases

Use a device collection only when every reachable client qualifies, applying the
selected confirmed-empty deployment-authority rule where its own requirements
pass. A smaller real qualifying collection can summarize coverage. Otherwise
retain independently supported individual SCCM_ClientDevice destinations.

User-targeted user execution reaches an individually verified User under the
[application user-targeted conditions](SCCM_DeployApplication.md#case-user-targeted-execution-as-a-user),
including qualifying recent activity and exact delivery/execution conditions.
Raw user membership is not an execution shortcut. Preserve SYSTEM/user context
and all actual mechanisms rather than inferring them from the role name.

Use [SCCM_AssignFullControl](SCCM_AssignFullControl.md) when the complete grant
route yields unrestricted site administration. Retain independently sufficient
restricted proofs; source names or extra partial grants do not establish that
independence. A copied full operation list in restricted assignments remains
restricted. The [additional assignment consequences](../proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution)
cover verified hijack, script execution, status-filter execution and the
non-traversable script case with external approval still missing.

## Rejected alternative: label an assignment change as a role edit

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; Administrative Users Modify only"] -->|"SCCM_ModifyRoleAndDeploy: rejected prerequisite"| C["Servers: SCCM_Collection"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The actor changes which roles/boundaries a record receives, not the operations
inside a role definition. Rights acquired after the assignment do not establish
that the role-edit prerequisite was already available. An independent role-edit
route can still be retained with its own complete proof.

## Rejected alternative: summarize a restricted assignment as FullControl

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; grant limited to Servers and Production Apps"] -->|"SCCM_AssignFullControl: rejected unrestricted claim"| SITE["PS1: SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The native grant boundaries remain. A role named Full Administrator is not proof
of unrestricted site access. Any independent infrastructure path to site control
needs its own verified steps; it cannot widen this direct grant by implication.

## Rejected alternative: traverse the shared role into another holder's targets

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Assign role: insufficient shared shortcut"| R["Existing SCCM_SecurityRole"]
    R -->|"Use unrelated holder's boundary: rejected"| C["Unqualified SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:2px
```

A role definition does not encode the actual recipient and allowed collections
and scopes of this future assignment. Calculate the complete route using those
specific boundaries rather than reusing every holder's targets.

## Before drawing the path

- Verify native Administrative Users Add or Modify authority and its actual
  permitted role/collection/scope grants; broad Read alone does not widen them.
- For Modify, verify the existing recipient and how the actor can use its rights.
- For Add, verify an existing usable Windows identity and a new SCCM entry.
- Verify existing role operations supply all needed chosen-code/deployment rights.
- Verify each allowed resulting assignment, execution identity, event and target.
- Record refreshes and other established actor-controlled steps without assuming
  a new role definition or extra scope/collection authority.
- Require actor-specific complete proofs for shared AdminScope and alternatives.
- Recalculate after changes and verify the new snapshot omits unsupported routes.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Modify an existing usable record and deploy | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Group-inherited Add and no personal SCCM entry | [Add case](#case-administrative-users-add-without-a-personal-sccm-record) |
| Device collection, individual client and qualified User | [Destination cases](#destination-and-complete-route-cases) |
| Wrong role-edit prerequisite | [Rejected role-edit label](#rejected-alternative-label-an-assignment-change-as-a-role-edit) |
| Restricted grant becomes site-wide | [Rejected summary](#rejected-alternative-summarize-a-restricted-assignment-as-fullcontrol) |
| Shared definition mixes assignment boundaries | [Rejected shared-role route](#rejected-alternative-traverse-the-shared-role-into-another-holders-targets) |

The [saved grant study](../research/sccm-execution-permissions.md#what-could-grant-access)
proved native Add/Modify, caller-record changes and restricted Full Administrator
grants. It did not execute this exact complete assignment-to-deployment example.
The [selected restricted-assignment design](../proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution)
records the owner decision. Verify fresh identity controls, denied grants, the
full downstream executable mechanism, scope/collection limits, existing entries,
source gaps and actual Composition before implementation. No new live test or
collector/schema change is approved by this document.
