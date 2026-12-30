# SCCM_ModifyRoleAndDeploy

Status: selected design; unimplemented. The owner selected this consequence
name and its role-edit prerequisite. Exact source checks, evidence fields and
schema still require review. No role change or execution occurs during collection.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | SCCM_Collection |
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | User |

Traversable calculated consequence. Role modification followed by chosen-code deployment through at least one verified application, baseline, classic package/program or task-sequence mechanism.

For a permitted edit that demonstrably yields unrestricted SCCM administration,
use the selected [distinct role-edit summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
instead of individual execution edges supported solely by that same broad proof.
Retain complete mechanism evidence and independently sufficient narrow routes.
The summary requires sufficient collection/scope boundaries already assigned;
it does not include granting new roles, collections or scopes. The selected
name is [SCCM_ModifyRoleToFullControl](SCCM_ModifyRoleToFullControl.md); neither a
copied operation list nor a role name alone establishes unrestricted authority. This method's ordinary execution
conditions remain required when retaining its proof.

A complete deployment route obtained by changing administrator assignments uses
[SCCM_AssignRoleAndDeploy](SCCM_AssignRoleAndDeploy.md). It requires a permitted
existing-role assignment and usable recipient; it does not imply a role-definition
edit, already-held deployment rights or unrestricted site authority. Keep each
route's actual prerequisite and complete boundaries explicit.

## Example and rule

- Alice holds an editable custom Deployment Editor role over Production Objects
  and the Servers device collection. This is an SCCM role, not an AD group.
- Its current definition permits Security Roles Modify but lacks a complete
  chosen-code deployment capability. Assume the verified allowed role edit adds
  every missing operation for an application route Alice can use.
- Servers contains Client1 and Client2. Both satisfy that route's deployment,
  delivery, execution-identity and event requirements. Bob lacks an independently
  sufficient role-editing route to these targets.

**Rule:** create one SCCM_ModifyRoleAndDeploy edge to Servers for the complete
application route. A qualifying baseline, package or task-sequence route may
support the same source/destination/kind edge, with separate complete evidence.
The name means at least one mechanism works; it does not claim all four do.

Alice must use her own applicable assignments after the role change. Editable
definitions held only by unrelated users do not transfer their boundaries.
Ordinary authority already held uses ordinary Deploy edges and separate proof.
Keep required permission refreshes and execution conditions visible. These
named people and this exact application combination are illustrative; the
focused lab separately tested package role-editing boundaries.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndDeploy| C["Servers: SCCM_Collection"]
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
    S -->|SCCM_ModifyRoleAndDeploy| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Alice's source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Deployment Editor: SCCM_SecurityRole; custom"]
    G -. "SCCM_Contains" .-> SC["Production Objects: SCCM_SecurityScope"]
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

Verify the actor can arrange a usable deployment, not merely change deployed code. Apply every selected underlying Deploy mechanism's checks, including the confirmed-empty device-collection rule. A narrower real collection can provide a complete summary; otherwise retain only supported individual targets.

Remove or restrict the actual role-edit permission, a necessary usable source
grant or the affected execution mechanism. Check independent surviving grants
and deployments before claiming access is removed. Changing a shared role
definition can affect other holders; removing a display line does not change SCCM.

## Destination cases

Collection destinations require complete qualifying coverage, or the selected
confirmed-empty device-collection authority case. A device destination requires
an individually verified complete route. User destinations follow the
[application user-targeted case](SCCM_DeployApplication.md#case-user-targeted-execution-as-a-user):
verify the recipient, qualifying recent activity and all execution conditions.
Do not turn raw user membership into traversable execution coverage.

## Considered alternative: separate names for each deployment workload

```mermaid
flowchart LR
    S["SCCM_AdminScope"] -->|"ModifyRoleToDeployApplication: earlier illustrative name"| T["Qualifying target"]
    S -->|"ModifyRoleToDeployPackage: earlier illustrative name"| T
```

This can represent valid separate routes, but repeats the same role-change and
deployment meaning in several kinds. The selected SCCM_ModifyRoleAndDeploy edge
retains each complete application, baseline, package or task-sequence proof in
the panel. It does not infer that all mechanisms qualify from one success.

## Considered alternative: an explicit intermediate role-change result

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Role-change step: considered, not selected"| P["Obtainable SCCM_AdminScope"]
    P -->|SCCM_DeployApplication| T["Qualifying target"]
```

This can preserve correct boundaries, but introduces a separately represented
obtainable result and its sharing/transition rules. The selected consequence
keeps the prerequisite in the action name. See the
[complete layout comparison](../proposals/2026-12-08-permission-edge-review.md#compare-action-specific-consequences-with-one-explicit-role-change-step).

## Rejected alternative: skip the role-edit prerequisite

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_DeployApplication: unsupported as already held"| T["Qualifying target"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The role currently lacks required operations. This ordinary action alone would
hide the required edit. If another complete grant independently supplies the
ordinary action, retain it with its own proof; that does not erase this route's
role-edit prerequisite.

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
| Permitted destinations and exceptions | [Destination cases](#destination-cases) |
| Obtainable result-node layout | [Considered intermediate step](#considered-alternative-an-explicit-intermediate-role-change-result) |
| Treat resulting rights as already held | [Rejected shortcut](#rejected-alternative-skip-the-role-edit-prerequisite) |
| Borrow another holder's boundary | [Rejected shared-role layout](../proposals/2026-12-08-permission-edge-review.md#rejected-layout-traverse-the-shared-role-and-all-holders-boundaries) |

Evidence: [Package role-editing boundary experiment](../research/2026-12-17-role-modification-deploy-versus-hijack.md) and [application deployment rules](SCCM_DeployApplication.md).
The [selected consequence grouping](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
records the four traversable names and separate approval-dependent information.
Before implementation, test complete and incomplete
routes, unrelated holders, conflicting boundaries, refresh behavior, alternative
proofs and actual Composition rendering. A selected graph design is not a claim
that every illustrated combination has been lab-tested.

