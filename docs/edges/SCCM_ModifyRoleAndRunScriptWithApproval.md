# SCCM_ModifyRoleAndRunScriptWithApproval

Status: selected design; unimplemented. The owner selected this name and
non-traversable meaning. Exact source checks, evidence fields and schema still
require review. Collection does not modify roles, request approval or run scripts.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScriptWithApproval | SCCM_Collection |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScriptWithApproval | SCCM_ClientDevice |

Informational and non-traversable. A verified permitted role edit can establish
chosen-code control and Run Scripts execution rights, with another eligible
person's approval the remaining external requirement. The role edit itself is
still required; this edge does not say the resulting rights are already held.

## Example and rule

- Alice holds an editable custom Script Role Editor role over Production Scripts
  and the Servers device collection. This is an SCCM role, not an AD group.
- Its current definition allows Security Roles Modify. Assume the permitted
  role edit is verified to supply chosen-code authoring and Run Scripts rights
  through Alice's actual assignments. Both Client1 and Client2 in Servers satisfy
  the remaining target and execution conditions.
- The observed hierarchy forbids self-approval. Alice has no established route
  to satisfy approval herself, change that restriction or control another
  eligible approver. Another person's approval is not established.
- Bob can only run fixed previously approved code and cannot obtain chosen-code
  control through a verified role edit.

**Rule:** retain Alice's SCCM_ModifyRoleAndRunScriptWithApproval edge to Servers
as information. It explains a usable role-editing route whose external approval
remains missing. Do not create the traversable ModifyRoleAndRunScript consequence
for that incomplete route. Bob's prepared-script ability does not qualify.

Retain the required edit, addable operations, usable assignment boundaries,
author identity, actual policy and missing approval in the panel. The collector
does not assume cooperation. These identities and the exact role-editing
combination are illustrative; saved script research demonstrated self-approval
refusal rather than this proposed graph output.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -. "SCCM_ModifyRoleAndRunScriptWithApproval" .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Alice's traversable path stops at AdminScope. The dotted consequence cannot
become an execution path through the collection's member relationships.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -. "SCCM_ModifyRoleAndRunScriptWithApproval" .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Alice's source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Script Role Editor: SCCM_SecurityRole; custom"]
    G -. "SCCM_Contains" .-> SC["Production Scripts: SCCM_SecurityScope"]
    G -. "SCCM_Contains" .-> C
    A -->|SCCM_ModifyRole| R
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid arrows are traversable; green highlights only the verified entry.
- Dotted arrows are informational, including the approval-dependent consequence.
- Blue identifies source grant associations to review for remediation.
- Red in rejected diagrams marks an unsupported execution or already-held claim.

Unmodeled supporting facts: the permitted role change, observed and addable
operations, any refresh step, chosen script code, author identity, actual approval
policy and the external approval still missing. Script and approval nodes are
not introduced by this diagram. Keep each complete conditional proof paired
with its actor, including group-inherited grants where applicable.

Remove or restrict the actual role-edit permission or a necessary usable grant
to remove this route. Preserve the approval barrier; do not present disabling it
as remediation. Other grants or independently complete execution routes can
survive, and removing a display line does not change SCCM permissions.

The selected [unrestricted role-edit execution summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
suppresses individual execution edges backed solely by its broad proof. This
informational approval-dependent finding has its own eligibility and is not
automatically discarded by that execution-summary rule.

## Destination and independent-route cases

Use a collection only when every reachable client meets the same stated
conditional requirements; otherwise retain individually verified client
destinations. Missing evidence about code control, target rights or required
role edits does not qualify merely because approval is also missing.

If a separately verified route can satisfy approval, evaluate the complete
[SCCM_ModifyRoleAndRunScript](SCCM_ModifyRoleAndRunScript.md) consequence for that
route. Do not claim that adding Approve bypasses a self-approval prohibition.
Assess any permitted policy change or controlled eligible approver separately.
Do not copy one actor's conditional proof to another actor sharing AdminScope.

The ordinary [SCCM_RunScriptWithApproval](SCCM_RunScriptWithApproval.md) applies
when chosen-code control and execution rights are already held. This derived
edge preserves the required role edit instead. Recalculate after relevant role,
assignment, author or policy changes; old approval states cannot justify new code.

## Rejected alternative: traverse the approval-dependent consequence

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"ModifyRoleAndRunScriptWithApproval: rejected traversal"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The missing approval is not under the actor's established control. A solid
execution path would claim an action that still needs another person's cooperation.

## Rejected alternative: label obtainable script rights as already held

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; role edit still required"] -. "SCCM_RunScriptWithApproval: rejected meaning" .-> C["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

This remains non-traversable but hides the role-edit prerequisite and misstates
the actor's current rights. The selected longer name retains that distinction.

## Considered alternative: omit the informational consequence

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    N["Missing information: usable role edit leads to script rights, with external approval still needed. Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

Omission would avoid displaying incomplete execution but hide a useful reviewed
finding. The selected design retains it as explicitly non-traversable information.

## Considered alternative: an intermediate obtainable result

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Role-change step: considered, not selected"| P["Obtainable SCCM_AdminScope"]
    P -. "SCCM_RunScriptWithApproval" .-> C["Client1: SCCM_ClientDevice"]
```

This could represent the distinction but adds a result node and associated
sharing/transition rules. The selected consequence-edge layout keeps the
required edit and external approval in one informational name.

## Before drawing the path

- Verify editing authority over an accessible custom role.
- Verify the actor can use the edited role through actual applicable assignments.
- Establish every operation and actor-controlled step needed for chosen-code
  control and execution rights after the edit, including refresh where required.
- Verify the actual author/approval policy and the external approval still missing.
- Assess any established self-approval, policy-change or controlled-approver route;
  do not invent one or assume another person's cooperation.
- Require all remaining target, delivery and execution conditions to qualify.
- Keep collection support and the consequence non-traversable as specified.
- Preserve independent proofs and re-evaluate stale imported claims after changes.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Edit supplies script rights, external approval missing | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Collection, individual client and independent complete route | [Destination cases](#destination-and-independent-route-cases) |
| Unsupported execution | [Rejected traversal](#rejected-alternative-traverse-the-approval-dependent-consequence) |
| Incorrect already-held claim | [Rejected ordinary name](#rejected-alternative-label-obtainable-script-rights-as-already-held) |
| Omit the useful finding | [Omission alternative](#considered-alternative-omit-the-informational-consequence) |
| Intermediate role-change result | [Result-node alternative](#considered-alternative-an-intermediate-obtainable-result) |

Evidence: [script author/approval behavior](../research/sccm-execution-permissions.md#script-execution-and-approval)
and [role-editing boundaries and refresh observations](../research/2026-12-17-role-modification-deploy-versus-hijack.md).
The [selected design](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
records this fifth, informational consequence alongside four traversable ones.
Before implementation, verify missing chosen-code control, missing execution
rights, unrelated role holders, approval barriers, changed code invalidating
approval, incomplete evidence, all endpoint cases and actual panel rendering.
