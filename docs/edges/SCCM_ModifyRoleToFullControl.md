# SCCM_ModifyRoleToFullControl

Status: selected design; unimplemented. The owner selected this name and
AdminScope-to-Site combination. Source checks, fields, traversal and schema still
need implementation review; this does not authorize collector or schema edits.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleToFullControl | SCCM_Site |

Traversable summary of unrestricted SCCM administration obtainable by changing
custom-role operations. The necessary collections and scopes must already be
assigned. It does not bundle widening administrator assignments. A refresh or
resave of unchanged assignments may be a verified required step.

## Example and rule


- Alice holds an editable custom Hierarchy Role Editor role with the applicable
  All object scope, All Systems and All Users and User Groups boundaries.
- Assume the verified allowed edit and any required refresh yield the actual
  complete unrestricted authority for PS1. This is not inferred from the role's
  name, root-collection names or a copied operation list alone.
- Alice also independently holds a custom Application Role Editor grant over
  Production Apps and Workstations. Its own editing authority, boundaries and
  execution conditions establish a restricted role-edit deployment route to
  Client1 and Client2 that survives removal of the broad grant.
- These roles are SCCM roles, not AD groups. This exact broad-summary graph and
  alternative grant are illustrative; the focused lab tested narrower package
  boundaries, not this unrestricted summary.

**Rule:** replace individual role-edit execution edges supported solely by the
same verified broad grant with the distinct summary. Retain their complete
mechanism-specific explanations and evidence in the summary panel. Keep the
independently supported restricted route visible. A required edit remains part
of the summary's meaning; ordinary SCCM_HasFullControl must not claim these
permissions are already held.

## Proposed paths


```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    S -->|SCCM_ModifyRoleAndDeploy| C["Workstations: SCCM_Collection; independent narrow route"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation


```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    S -->|SCCM_ModifyRoleAndDeploy| C["Workstations: SCCM_Collection; independent narrow route"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> BROAD["Broad source grant: SCCM_RoleAssignment"]
    AU -. "SCCM_HasAssignment" .-> NARROW["Independent narrow grant: SCCM_RoleAssignment"]
    BROAD -. "SCCM_Contains" .-> BR["Hierarchy Role Editor: SCCM_SecurityRole; custom"]
    BROAD -. "SCCM_Contains" .-> SYSTEMS["All Systems: SCCM_Collection"]
    BROAD -. "SCCM_Contains" .-> USERS["All Users and User Groups: SCCM_Collection"]
    BROAD -. "SCCM_Contains" .-> ALL["All: SCCM_SecurityScope"]
    NARROW -. "SCCM_Contains" .-> NR["Application Role Editor: SCCM_SecurityRole; custom"]
    NARROW -. "SCCM_Contains" .-> C
    NARROW -. "SCCM_Contains" .-> APPS["Production Apps: SCCM_SecurityScope"]
    A -->|SCCM_ModifyRole| BR
    A -->|SCCM_ModifyRole| NR
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 6,9,10,11 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight selected calculated paths.
- Dotted arrows are informational source grants and grant components.
- Blue identifies broad-grant associations to review for summary remediation.
- Red in rejected alternatives marks unsupported claims, not emitted edges.

Unmodeled supporting facts: observed and addable operations, the permitted edit
sequence and refresh, verified unrestricted collection/object-scope coverage,
site applicability, and the narrow route's own chosen-code/deployment conditions.
The independent route cannot borrow any required permission or boundary from the
broad grant when checking whether it survives.

Remove or restrict the actual broad source of obtainable unrestricted authority
to address the summary; then recalculate all remaining grants. Removing the broad
assignment can leave the narrow deployment route intact. Another broad route may
also preserve the summary. Merely removing a line from the picture changes no
SCCM permissions.

## Considered alternative: retain every method solely backed by the broad grant

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    S -->|"ModifyRoleAndDeploy: same broad grant only"| C["Qualifying client target"]
    S -->|"ModifyRoleAndHijack: same broad grant only"| C
```

This could be correct if each method qualifies, but repeats the same unrestricted
source in individual action edges. The selected summary retains complete method
evidence without those redundant execution edges. It does not invent qualifying
hijacks when a future operation is missing.

## Rejected alternative: use the ordinary already-held summary

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; required role edit not performed"] -->|"SCCM_HasFullControl: rejected already-held meaning"| SITE["PS1: SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

This loses the required role edit and misstates current authority. Keep the
ordinary summary for unrestricted administration actually held. If a separate
current grant independently establishes it, preserve that ordinary route with
its own proof.

## Rejected alternative: remove independently supported narrow paths

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    N["Missing result: narrow deployment still survives broad-grant removal. Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

Hiding the independent route makes broad-grant removal look like complete
remediation. Decide independence from complete proof, not merely a different
role name or an extra partial assignment.

## Verification limits

Before implementation, establish actual unrestricted operations after the
allowed edit and verify the necessary assignment boundaries already exist before
it; root names and copied full operation lists are not enough. Verify a route
requiring new collection/scope assignments does not qualify for this summary.
Any unchanged-assignment refresh must preserve the original boundaries. Check broad-only, narrow-only, broad-plus-independent-narrow,
partial combinations requiring the broad grant, alternative broad proofs and
restricted roles named Full Administrator. Preserve correct shared AdminScope
entries and omit unsupported summaries in the new snapshot.

Apply the same verified site/collection traversal limits as the ordinary
[site summary](SCCM_HasFullControl.md). Unrestricted
administration does not establish every existing future run, script approval or
execution identity. Suppress only complete individual execution edges supported
solely by the summarized broad proof. Informational approval-dependent findings
remain subject to their own eligibility; this execution-summary decision does
not automatically discard them. The name is selected; source fields, panel format, traversal and
schema remain unimplemented. No new live experiment is claimed by this selection.


## Naming and related meanings

FullControl means unrestricted SCCM administration over the destination site,
not merely the Full Administrator role name or every operation added to a
restricted role. Earlier AllPermissions/AllAccess/FullAdmin wording and the
AddAllPermissionsToRole suggestion are considered names, not additional emitted
kinds. The latter describes the edit but does not establish its usable coverage.

- [SCCM_HasFullControl](SCCM_HasFullControl.md) is authority already held.
- [SCCM_AssignFullControl](SCCM_AssignFullControl.md) describes assigning the
  authority, including necessary role/collection/scope associations.
- [SCCM_ModifyRole](SCCM_ModifyRole.md) reaches the editable role definition
  control of the actual custom definition; changing it does not transfer other
  holders' identities or assignments.

## Before drawing the path

- Establish real editing authority over the accessible custom role.
- Establish the actor can use its changed permissions through existing grants.
- Verify complete unrestricted operations and the already-assigned collection
  and scope boundaries; do not infer them from names or IDs alone.
- Verify the edit needs no expansion of those assignments; any additional
  grant/change requires a separate complete route.
- Preserve refresh steps and independent sufficient proofs.
- Suppress only execution edges backed solely by the summarized broad proof.
- Keep independently sufficient restricted routes and informational facts with
  their own eligibility. Do not borrow the broad grant to prove independence.
- Validate all site coverage, outgoing traversal and the output after a permission change.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Edit completes unrestricted authority within existing assignments | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Redundant method edges | [Considered method duplication](#considered-alternative-retain-every-method-solely-backed-by-the-broad-grant) |
| Misstate authority as already held | [Rejected ordinary summary](#rejected-alternative-use-the-ordinary-already-held-summary) |
| Remove a surviving restricted route | [Rejected omission](#rejected-alternative-remove-independently-supported-narrow-paths) |
| Definition edits versus assignment changes | [Related meanings](#naming-and-related-meanings) |

The [package role-edit study](../research/2026-12-17-role-modification-deploy-versus-hijack.md)
proved that copying all operations does not remove collection boundaries. It did
not validate this unrestricted summary. The [original grant/role research](../research/sccm-execution-permissions.md#what-could-grant-access)
supplies separate operation and boundary evidence. Verify the exact global root
IDs, All object scope, complete operation set, identity and imported reachability
before implementation. The example is a selected design, not reported live output.
