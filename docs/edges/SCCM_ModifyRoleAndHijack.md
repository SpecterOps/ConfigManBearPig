# SCCM_ModifyRoleAndHijack

Status: selected design; unimplemented. The owner selected this consequence
name and its role-edit prerequisite. Exact source checks, evidence fields and
schema still require review. No role change or execution occurs during collection.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | SCCM_Collection |
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | User |

Traversable calculated consequence. Role modification followed by chosen-code control of an existing deployment with an established future operation capable of executing the changed code.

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

- Alice holds an editable custom Package Editor role over Production Packages
  and an empty assigned device collection. It initially grants Security Roles
  Modify, not a complete package-editing capability.
- Assume a verified role edit supplies the missing code-control operations.
  A package in Production Packages is already deployed to Servers, containing
  Client1 and Client2. Alice cannot arrange a fresh deployment to Servers.
- Client1 has a qualifying scheduled future run. Client2 completed its one-time
  program and has no independently established future execution. Bob holds no
  other grant establishing Alice's access.

**Rule:** Alice receives SCCM_ModifyRoleAndHijack to Client1. The empty assigned
collection does not remove a separately verified object-modification route.
Do not summarize Servers when that would expose Client2 without a future run.

The edge can represent a verified application, baseline, package or task-sequence
hijack. Keep the exact changed component and future mechanism together in each
route's explanation. A new deployment or hypothetical manual click is not a
substitute for this edge's established future operation. These names and the
two-client contrast are illustrative; the focused package experiment demonstrated
the corresponding outside-collection role-editing distinction on one lab client.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndHijack| C1["Client1: SCCM_ClientDevice; future run verified"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The entry represents current authority to perform the required role change.
The consequence describes obtainable execution, not execution already held.
Do not create a direct HasEffectiveAccess entry to hypothetical post-edit rights.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndHijack| C1["Client1: SCCM_ClientDevice; future run verified"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Alice's source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Package Editor: SCCM_SecurityRole; custom"]
    G -. "SCCM_Contains" .-> SC["Production Packages: SCCM_SecurityScope"]
    G -. "SCCM_Contains" .-> C["Empty Editor Collection: SCCM_Collection; empty"]
    A -->|SCCM_ModifyRole| R
    TARGETS["Servers: SCCM_Collection"] -->|SCCM_HasMember| C1
    TARGETS -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice; no qualifying future run"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6 stroke:#1565c0,color:#1565c0,stroke-width:2px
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

Verify chosen-code control and an established future operation for the exact changed component on each destination. A completed installation can still have a qualifying detection/discovery event; a completed one-time package alone proves no future run. Code changes and new-deployment authority are separate routes.

Remove or restrict the actual role-edit permission, a necessary usable source
grant or the affected execution mechanism. Check independent surviving grants
and deployments before claiming access is removed. Changing a shared role
definition can affect other holders; removing a display line does not change SCCM.

## Destination cases

A collection destination requires every reachable target to qualify for the
hijack action. Membership alone does not establish a future run; confirmed empty
membership does not waive that requirement. Use individual qualifying devices
when coverage is partial. User-targeted user execution reaches a verified User
with its own activity, delivery and future-event evidence, following the
[application route rules](../proposals/2026-12-08-permission-edge-review.md#selected-application-names-and-scheduled-future-execution).

## Considered alternative: separate names for each hijacked workload

```mermaid
flowchart LR
    S["SCCM_AdminScope"] -->|"ModifyRoleToHijackApplication: earlier illustrative name"| T["Qualifying target"]
    S -->|"ModifyRoleToHijackPackage: earlier illustrative name"| T
```

Separate kinds could preserve the individual mechanisms, but add names without
changing their shared meaning: edit a usable role, then control chosen code in
an established future operation. The selected edge keeps complete independent
mechanism proofs and future events in its panel, never a mixed partial proof.

## Considered alternative: an explicit intermediate role-change result

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Role-change step: considered, not selected"| P["Obtainable SCCM_AdminScope"]
    P -->|SCCM_HijackDeployedPackage| T["Qualifying target"]
```

This can preserve correct boundaries, but introduces a separately represented
obtainable result and its sharing/transition rules. The selected consequence
keeps the prerequisite in the action name. See the
[complete layout comparison](../proposals/2026-12-08-permission-edge-review.md#compare-action-specific-consequences-with-one-explicit-role-change-step).

## Rejected alternative: skip the role-edit prerequisite

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_HijackDeployedPackage: unsupported as already held"| T["Qualifying target"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The role currently lacks required operations. This ordinary action alone would
hide the required edit. If another complete grant independently supplies the
ordinary action, retain it with its own proof; that does not erase this route's
role-edit prerequisite.

Show every independently verified route in Composition. Group alternative
complete grant proofs under their own execution mechanism and future event.
See the [Payroll and Inventory example](../proposals/2026-12-08-permission-edge-review.md#evidence-that-stays-paired).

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

Evidence: [Focused package role-editing experiment](../research/2026-12-17-role-modification-deploy-versus-hijack.md) and [route-specific future execution checks](../proposals/2026-12-08-permission-edge-review.md#routes-that-need-separate-table-rows).
The [selected consequence grouping](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
records the four traversable names and separate approval-dependent information.
Before implementation, test complete and incomplete
routes, unrelated holders, conflicting boundaries, refresh behavior, alternative
proofs and actual Composition rendering. A selected graph design is not a claim
that every illustrated combination has been lab-tested.

