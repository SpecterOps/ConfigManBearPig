# SCCM_ModifyRoleAndRunScript

Status: selected design; unimplemented. The owner selected this consequence
name and its role-edit prerequisite. Exact source checks, evidence fields and
schema still require review. No role change or execution occurs during collection.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScript | SCCM_Collection |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScript | SCCM_ClientDevice |

Traversable calculated consequence. Role modification followed by SCCM Run Scripts execution of chosen code with the approval requirements satisfied.

For a permitted edit that demonstrably yields unrestricted SCCM administration,
use the selected [distinct role-edit summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
instead of individual execution edges supported solely by that same broad proof.
Retain complete mechanism evidence and independently sufficient narrow routes.
The summary requires sufficient collection/scope boundaries already assigned;
it does not include granting new roles, collections or scopes. The selected
name is [SCCM_ModifyRoleToFullControl](SCCM_ModifyRoleToFullControl.md); neither a
copied operation list nor a role name alone establishes unrestricted authority. This method's ordinary execution
conditions remain required when retaining its proof.

## Example and rule

- Alice holds an editable custom Script Editor role over Production Scripts
  and Servers. This is an SCCM role, not an AD group.
- Its current definition grants Security Roles Modify. Assume a verified role
  change adds the required script code-control and target-execution operations.
- In this illustrative case the observed hierarchy permits self-approval, and
  Alice can add and use the required approval operations. All remaining code,
  object-scope, collection and execution conditions qualify.
- Servers contains Client1 and Client2, and both qualify. Bob can only run a fixed
  previously approved script and has no separately established chosen-code route.

**Rule:** Alice receives SCCM_ModifyRoleAndRunScript to Servers only after the
complete obtainable capability is established. Merely adding Create and Approve
does not bypass an observed rule prohibiting self-approval. If another person's
approval is still missing, withhold this traversable edge.

Keep the actual hierarchy policy, author identity, code-control operation and
approval route in the evidence. The collector does not modify the role, change
approval policy or execute a script. This exact self-approval example is
hypothetical; the saved lab script tests instead observed self-approval refusal.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndRunScript| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The entry represents current authority to perform the required role change.
The consequence describes obtainable execution, not execution already held.
Do not create a direct HasEffectiveAccess entry to hypothetical post-edit rights.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndRunScript| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Alice's source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Script Editor: SCCM_SecurityRole; custom"]
    G -. "SCCM_Contains" .-> SC["Production Scripts: SCCM_SecurityScope"]
    G -. "SCCM_Contains" .-> C
    A -->|SCCM_ModifyRole| R
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid arrows are traversable; green highlights the selected attack path.
- Dotted arrows are informational grant support.
- Blue identifies source grant associations to review for remediation.
- Red in rejected alternatives marks an unsupported connection.

Unmodeled supporting facts: the observed operations, exact permitted edit, any
permission refresh, the actor's usable assignment boundaries, and the
method-specific execution conditions below. Keep complete independent routes
separate in the panel. A shared role does not merge source grants or transfer
another holder's collections or object scopes.

Verify chosen-code control, target execution rights and a usable approval route after the permitted role edit. Fixed prepared-script execution alone is insufficient. Do not assume mutable settings are permanent barriers or that the actor can change them without verified authority.

Remove or restrict the actual role-edit permission, a necessary usable source
grant or the affected execution mechanism. Check independent surviving grants
and deployments before claiming access is removed. Changing a shared role
definition can affect other holders; removing a display line does not change SCCM.

## Destination and approval cases

Use a collection only when every reachable client qualifies; otherwise use
verified SCCM_ClientDevice destinations. The endpoint is not a promise of an AD
user compromise. Another person's missing approval blocks this traversable
consequence. Use the selected non-traversable
[SCCM_ModifyRoleAndRunScriptWithApproval](SCCM_ModifyRoleAndRunScriptWithApproval.md)
when the role edit establishes chosen-code control and execution rights and
another person's approval is the remaining external requirement. Do not use
SCCM_RunScriptWithApproval to imply rights obtainable only after an edit are
already held.

## Considered alternative: an explicit intermediate role-change result

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Role-change step: considered, not selected"| P["Obtainable SCCM_AdminScope"]
    P -->|SCCM_RunScript| T["Qualifying target"]
```

This can preserve correct boundaries, but introduces a separately represented
obtainable result and its sharing/transition rules. The selected consequence
keeps the prerequisite in the action name. See the
[complete layout comparison](../proposals/2026-12-08-permission-edge-review.md#compare-action-specific-consequences-with-one-explicit-role-change-step).

## Rejected alternative: skip the role-edit prerequisite

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_RunScript: unsupported as already held"| T["Qualifying target"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The role currently lacks required operations. This ordinary action alone would
hide the required edit. If another complete grant independently supplies the
ordinary action, retain it with its own proof; that does not erase this route's
role-edit prerequisite.

## Rejected alternative: assume approval follows from adding Approve

```mermaid
flowchart LR
    S["SCCM_AdminScope; role editable"] -->|"ModifyRoleAndRunScript: rejected while approval missing"| T["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

In this variant the hierarchy prohibits self-approval, and another person's
approval is not established. Adding Create and Approve does not remove that
restriction. Verify any usable authority to change the policy separately;
otherwise withhold the traversable consequence. The selected
[SCCM_ModifyRoleAndRunScriptWithApproval](SCCM_ModifyRoleAndRunScriptWithApproval.md)
records the conditional route without permitting execution traversal.

## Before drawing the path

- Verify the actor can edit the identified custom role; built-in roles are immutable.
- Verify how the actor can use its changed permissions through actual assignments.
- Identify missing operations and establish that the permitted edit can add them.
- Verify the complete target boundary, chosen code, execution identity and event.
- Preserve refresh or additional actions; the lab's unchanged-assignment refresh
  does not establish a universal requirement for every role-editing route.
- Check every actor entering a shared AdminScope qualifies for this consequence.
- Distinguish confirmed absence from missing or incomplete evidence.
- Recalculate changed results and verify the new snapshot omits unsupported routes.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Complete role-edit consequence | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Permitted destinations and exceptions | [Destination cases](#destination-and-approval-cases) |
| Obtainable result-node layout | [Considered intermediate step](#considered-alternative-an-explicit-intermediate-role-change-result) |
| Treat resulting rights as already held | [Rejected shortcut](#rejected-alternative-skip-the-role-edit-prerequisite) |
| Borrow another holder's boundary | [Rejected shared-role layout](../proposals/2026-12-08-permission-edge-review.md#rejected-layout-traverse-the-shared-role-and-all-holders-boundaries) |

Evidence: [Run Scripts approval experiments](../research/sccm-execution-permissions.md#script-execution-and-approval) and [complete RunScript rules](SCCM_RunScript.md).
The [selected consequence grouping](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
records the four traversable names and separate approval-dependent information.
Before implementation, test complete and incomplete
routes, unrelated holders, conflicting boundaries, refresh behavior, alternative
proofs and actual Composition rendering. A selected graph design is not a claim
that every illustrated combination has been lab-tested.

