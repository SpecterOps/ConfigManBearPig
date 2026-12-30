# SCCM_ModifyRoleAndRunStatusFilter

Status: selected design; unimplemented. The owner selected this consequence
name and its role-edit prerequisite. Exact source checks, evidence fields and
schema still require review. No role change or execution occurs during collection.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndRunStatusFilter | Computer |

Traversable calculated consequence. Role modification followed by chosen-command execution through a usable matching status filter on the actual executing site-server Computer.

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

- Alice holds an editable custom Site Role Editor role with Security Roles
  Modify. Its assignment uses Default object scope and an empty Servers device
  collection. The role is an SCCM role, not an AD group.
- The site object is within the applicable object scope. A verified role edit
  lets Alice add and use Site Read plus Manage Status Filters.
- Alice can supply the filter command and arrange a usable matching status event.
  PS1-PSS is the actual executing site server.
- Bob has no independently sufficient role-editing site-execution route.

**Rule:** draw SCCM_ModifyRoleAndRunStatusFilter to the verified PS1-PSS Computer.
Do not require a populated client collection or draw this action to every SCCM
client. Empty membership neither blocks this established site route nor supplies
any otherwise missing site permission.

The role-edit prerequisite, changed operations, usable event and actual execution
identity belong in the explanation. Changing an unrelated person's role does
not give Alice that person's site authority. Alice and Bob are illustrative
identities; saved lab research demonstrated the underlying role-editing route
from an empty collection and Default scope to SYSTEM execution on PS1-PSS.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndRunStatusFilter| T["PS1-PSS: Computer"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The entry represents current authority to perform the required role change.
The consequence describes obtainable execution, not execution already held.
Do not create a direct HasEffectiveAccess entry to hypothetical post-edit rights.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_ModifyRoleAndRunStatusFilter| T["PS1-PSS: Computer"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Alice's source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Site Role Editor: SCCM_SecurityRole; custom"]
    G -. "SCCM_Contains" .-> SC["Default: SCCM_SecurityScope"]
    G -. "SCCM_Contains" .-> C["Empty Servers: SCCM_Collection; empty"]
    A -->|SCCM_ModifyRole| R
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

Verify the editable custom role, the actor's usable site/object-scope authority, addable Site Read and Manage Status Filters operations, chosen command and a usable matching event. Identify the actual executing site-server Computer rather than inferring every provider or client is a target.

Remove or restrict the actual role-edit permission, a necessary usable source
grant or the affected execution mechanism. Check independent surviving grants
and deployments before claiming access is removed. Changing a shared role
definition can affect other holders; removing a display line does not change SCCM.

## Destination case

The destination is the actual executing Computer. A client device, collection,
database server or SMS Provider is not substituted based on its relationship to
the site. A further path from that computer requires its own separately verified
authority. A role-edit result that only qualifies on the site must not inherit
client deployment targets from another actor.

## Considered alternative: an explicit intermediate role-change result

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"Role-change step: considered, not selected"| P["Obtainable SCCM_AdminScope"]
    P -->|SCCM_RunStatusFilter| T["Qualifying target"]
```

This can preserve correct boundaries, but introduces a separately represented
obtainable result and its sharing/transition rules. The selected consequence
keeps the prerequisite in the action name. See the
[complete layout comparison](../proposals/2026-12-08-permission-edge-review.md#compare-action-specific-consequences-with-one-explicit-role-change-step).

## Rejected alternative: skip the role-edit prerequisite

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_RunStatusFilter: unsupported as already held"| T["Qualifying target"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The role currently lacks required operations. This ordinary action alone would
hide the required edit. If another complete grant independently supplies the
ordinary action, retain it with its own proof; that does not erase this route's
role-edit prerequisite.

## Rejected alternative: require a populated deployment collection

```mermaid
flowchart LR
    S["SCCM_AdminScope"] -. "Assigned boundary: informational" .-> E["Empty Servers: SCCM_Collection"]
    N["Missing result: verified site execution was omitted because the collection was empty. Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

This would miss the demonstrated site route. The actual site/object-scope
authority, chosen command and usable status event justify the Computer target;
device membership is not its execution prerequisite.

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
| Permitted destinations and exceptions | [Destination cases](#destination-case) |
| Obtainable result-node layout | [Considered intermediate step](#considered-alternative-an-explicit-intermediate-role-change-result) |
| Treat resulting rights as already held | [Rejected shortcut](#rejected-alternative-skip-the-role-edit-prerequisite) |
| Borrow another holder's boundary | [Rejected shared-role layout](../proposals/2026-12-08-permission-edge-review.md#rejected-layout-traverse-the-shared-role-and-all-holders-boundaries) |

Evidence: [Demonstrated role edit to site execution](../research/sccm-execution-permissions.md#role-modification-can-reach-the-site-despite-an-empty-collection) and [status-filter execution rules](SCCM_RunStatusFilter.md).
The [selected consequence grouping](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
records the four traversable names and separate approval-dependent information.
Before implementation, test complete and incomplete
routes, unrelated holders, conflicting boundaries, refresh behavior, alternative
proofs and actual Composition rendering. A selected graph design is not a claim
that every illustrated combination has been lab-tested.

