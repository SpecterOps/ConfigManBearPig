# SCCM_RunScript

Status: name and traversable complete-execution meaning selected, December 16,
2026. The collector does not emit this kind. Remaining route checks and evidence
fields still need review; this design decision authorizes no code or schema edit.

Layout B is [selected for Composition](../proposals/2026-12-08-permission-edge-review.md#selected-role-assignment-nodes):

- SCCM_RoleAssignment keeps one source grant's role, assigned collections and
  assigned security scopes together.
- SCCM_AdminScope represents the acting principal's calculated effective
  permissions from all applicable SCCM_AdminUser records, including group-backed
  records reached through verified membership.

Assignment, role, scope and collection support is informational and
non-traversable. Actions originate at AdminScope after the complete permission
and execution checks. The [SCCM_HasEffectiveAccess reference](SCCM_HasEffectiveAccess.md)
explains direct and combined group grants. Supporting grants use
[SCCM_HasAssignment](SCCM_HasAssignment.md) and [SCCM_Contains](SCCM_Contains.md).
These selected names and endpoints remain unimplemented; source checks and final
schema review are still required.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_RunScript | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_RunScript | SCCM_Collection |

Selected traversable execution action. The collection combination is permitted
only when the complete capability applies to every reachable device under the
selected collection rules. It is not a relationship granting access to AD Users.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

A required script-execution role edit uses the selected
[SCCM_ModifyRoleAndRunScript](SCCM_ModifyRoleAndRunScript.md) consequence from AdminScope.
This ordinary action requires complete authority already held; the derived
consequence must retain the required role change and its own complete proof.

## Example and rule

- Alice holds custom SCCM Script Author and Script Approver roles over the
  Production Scripts security scope, and Script Runner over Servers. These are
  SCCM roles, not AD groups.
- Servers contains Client1 and Client2, both eligible managed clients.
- For this example, the observed hierarchy policy permits self-approval, and
  Alice's granted operations allow her to author, approve and run her script.
- Bob has only Script Runner and access to a fixed approved inventory script.

**Rule:** represent Alice's ability to supply chosen code, satisfy the actual
approval rules and request its execution as SYSTEM on the qualifying clients.
Run Script permission alone does not establish that complete capability.

Alice enters her calculated AdminScope through SCCM_HasEffectiveAccess. Its
SCCM_RunScript action may reach Servers because both clients qualify; otherwise
reach only independently qualifying devices. Keep the existing script version
where applicable, code-control proof, approval policy/state, granting assignments
and targets
together in the edge entity panel. Execution still depends on usable delivery
and client conditions; an accepted request is not proof the code ran.

The named people, custom roles, self-approval example and proposed graph are
illustrative. Saved lab work established script execution and default
self-approval denials; it did not test disabling that policy. Verify this
example's complete combination before implementing its route.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_RunScript| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_RunScript| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Script Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Script Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Scripts: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Approver["Script Approver grant: SCCM_RoleAssignment"]
    Grant_Approver -. "SCCM_Contains" .-> Approver["Script Approver: SCCM_SecurityRole"]
    Grant_Approver -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Approver -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Runner["Script Runner grant: SCCM_RoleAssignment"]
    Grant_Runner -. "SCCM_Contains" .-> Runner["Script Runner: SCCM_SecurityRole"]
    Grant_Runner -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Runner -. "SCCM_Contains" .-> C
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8,9,11,12,13,15,16 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend:

- Solid arrows are traversable in the proposed view; collection traversal is conditional on complete coverage.
- Dotted arrows are informational assignments; blue identifies assignments to review for remediation.
- Green identifies the selected attack path. SCCM_IsMappedTo is supporting mapping, not a required entry hop.

Unmodeled supporting facts:

- Alice supplies the exact code that receives approval and is requested for execution.
- The observed approval policy permits this author to approve that version.
- Both clients satisfy the route's delivery and execution requirements.

Show contributing membership chains if authority is inherited. Show
SCCM_SameHostAs when a device has verified AD correlation; its absence does not
invalidate an otherwise supported SCCM client route. Scripts and approval facts
are evidence, not new graph node kinds.

## Rejected alternative: Run Script permission alone means arbitrary execution

Bob may run fixed approved code but cannot choose new executable content.
Giving him the proposed execution action would overstate his authority.

```mermaid
flowchart LR
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|"SCCM_RunScript: rejected claim"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red marks the rejected connection. An approved script with demonstrably
controllable executable inputs would require a separately established route;
do not infer that property merely because a script has parameters.

## Rejected alternative: combining permissions bypasses author separation

When hierarchy policy forbids self-approval, Alice having Create, Approve and Run
does not make her own changed script runnable. Group inheritance does not create
a second authenticated author or approver.

```mermaid
flowchart LR
    A["Alice: User; self-approval forbidden"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|"SCCM_RunScript: rejected approval bypass"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red marks the rejected connection. Do not assume an unrelated approver will
cooperate or extend the separate Add-only delegation identity assumption to
script approval. Any route using another controlled identity or changing the
hierarchy policy needs its own reviewed authority and sequence.

The owner selected a separate non-traversable
[SCCM_RunScriptWithApproval](SCCM_RunScriptWithApproval.md) relationship to make
approval-dependent access visible without creating an execution path. It requires
chosen-code control and execution rights, with another approver's approval as
the only missing prerequisite. Run-only access to fixed prepared scripts does
not qualify for either relationship. Do not emit SCCM_RunScript for a route
whose required approval is still dependent on another person's choice.

## Before drawing the path

- Establish control of chosen executable code. Identify the version for an existing script; for new authoring, describe the permitted creation and approval sequence without inventing a future script ID or version.
- Establish readable script scope and target collection authority from their own assignments.
- Read the actual author-approval policy; an unread policy is unknown, not disabled.
- Establish approval for the code that will run, including author restrictions and any reset after an edit.
- Establish a supported execution request and usable client conditions. Scheduling support must be checked for the collected version and action.
- Retain complete alternative routes separately. Do not join one script's approval to another script's contents.

Updating an approved script reset approval in the saved PS1 tests. Those tests
required SMS Scripts Create for UpdateScript; Modify alone failed. Treat these
as version-specific evidence, not permission names to guess from an API action.
Editing a script with a scheduled run does not automatically establish a hijack:
verify approval and which version the scheduled operation will execute.

**Remediation:** remove or restrict the assignments supplying code control,
approval or execution, or enforce author separation where it blocks this route.
For built-in roles, remove or replace the assignment rather than suggest editing
its fixed permissions; assess alternative sufficient routes before claiming a fix.

## Evidence and checks still required

- [Saved script execution and approval results](../research/sccm-execution-permissions.md#script-execution-and-approval).
- [Saved script tests](../../tests/integration/permissions/scripts.ps1), [approval tests](../../tests/integration/permissions/script_approval.ps1), and [edit tests](../../tests/integration/permissions/script_modification.ps1).
- [Microsoft script authoring, approval and execution](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts).
- [Selected permission-edge design](../proposals/2026-12-08-permission-edge-review.md).

Before implementation, verify author separation enabled/disabled, unknown policy,
fixed prepared scripts, approval reset, split-group permissions, wrong script
scope, wrong collection, incomplete client coverage and exact scheduled-version
behavior. Inspect the rendered panel and Composition as well as saved facts.
No new live experiment was run for this draft. The name is selected; evidence
fields, remaining source-read requirements and schema still need review.
