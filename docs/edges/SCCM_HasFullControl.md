# SCCM_HasFullControl

Status: selected design name and endpoints; unimplemented. The current collector
uses SCCM_AllPermissions. This is the selected replacement and AdminScope-only
RBAC source, not approval to edit collector code or schema.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_HasFullControl | SCCM_Site |

Traversable summary of unrestricted SCCM administration already held. Require
complete operations and required collection/security-scope coverage, not merely
a Full Administrator role name.

## Example and rule

- Alice has a verified Full Administrator assignment with the complete required
  operations, All object scope, All Systems and All Users and User Groups
  boundaries. These are SCCM role/scope/collection inputs, not AD groups.
- Assume the collected evidence establishes unrestricted authority for PS1.
  Alice needs no role edit or new administrator assignment to obtain it.
- Alice independently holds Application Author and Application Deployment
  Manager over Production Apps and Workstations. That complete application route
  covers Client1 and Client2 without borrowing the broad grant.
- Bob has a role named Full Administrator but restricted boundaries. Its name
  alone does not establish this summary.

**Rule:** connect Alice's current AdminScope to PS1 with SCCM_HasFullControl.
Omit individual execution methods backed solely by the same verified broad
proof, retaining their complete evidence. Keep the independent Workstations
route visible because it survives removal of that broad grant.

This is authority already held, not a permission-changing action. Do not invent
future hijack events, script approval or target execution conditions from the
summary. The named people and exact summary output are illustrative; source
completeness and the actual unrestricted case require implementation checks.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_HasFullControl| SITE["PS1: SCCM_Site"]
    S -->|SCCM_DeployApplication| C["Workstations: SCCM_Collection; independent route"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_HasFullControl| SITE["PS1: SCCM_Site"]
    S -->|SCCM_DeployApplication| C["Workstations: SCCM_Collection; independent route"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> B["Broad grant: SCCM_RoleAssignment"]
    B -. "SCCM_Contains" .-> R["Full Administrator: SCCM_SecurityRole"]
    B -. "SCCM_Contains" .-> SYS["All Systems: SCCM_Collection"]
    B -. "SCCM_Contains" .-> USERS["All Users and User Groups: SCCM_Collection"]
    B -. "SCCM_Contains" .-> ALL["All: SCCM_SecurityScope"]
    AU -. "SCCM_HasAssignment" .-> GA["Author grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> AR["Application Author: SCCM_SecurityRole"]
    GA -. "SCCM_Contains" .-> C
    GA -. "SCCM_Contains" .-> APPS["Production Apps: SCCM_SecurityScope"]
    AU -. "SCCM_HasAssignment" .-> GD["Deployer grant: SCCM_RoleAssignment"]
    GD -. "SCCM_Contains" .-> DR["Application Deployment Manager: SCCM_SecurityRole"]
    GD -. "SCCM_Contains" .-> C
    GD -. "SCCM_Contains" .-> APPS
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 6,8,9,10 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight selected calculated paths.
- Dotted arrows are informational assignment support.
- Blue identifies broad-grant associations to review for remediation.
- Red in rejected alternatives marks unsupported claims.

Unmodeled supporting facts include the complete operation list, verified root
IDs, object-scope coverage, site applicability, and the independent route's
chosen-code/execution requirements. Group inheritance additionally needs its own
verified membership chains; this picture shows direct assignments.

Remove or restrict the actual broad grant, then recalculate. The narrow route
remains if its own complete proof survives; another broad proof can also preserve
the summary. Built-in definitions cannot be edited as custom roles.

## Rejected alternative: infer unrestricted authority from a role name

```mermaid
flowchart LR
    S["Bob's SCCM_AdminScope; Full Administrator role with restricted boundaries"] -->|"SCCM_HasFullControl: rejected"| SITE["PS1: SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

A role name or root names alone do not establish complete operations and object
access. Retain independently supported restricted actions.

## Considered alternative: retain every broad-grant method

```mermaid
flowchart LR
    S["SCCM_AdminScope"] -->|SCCM_HasFullControl| SITE["SCCM_Site"]
    S -->|"DeployApplication: same broad proof only"| C["Qualifying client"]
    S -->|"DeployPackage: same broad proof only"| C
```

This could be correct if each route qualifies, but repeats the same broad proof.
The selected summary retains complete method evidence without those redundant
execution edges. Independent narrow routes remain separately visible.

## Rejected alternative: treat obtainable rights as already held

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; role edit still required"] -->|"SCCM_HasFullControl: rejected current-rights claim"| SITE["SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

Use [SCCM_ModifyRoleToFullControl](SCCM_ModifyRoleToFullControl.md) when an edit
completes unrestricted authority within already sufficient assignments. Use
[SCCM_AssignFullControl](SCCM_AssignFullControl.md) for a verified grant route.

## Before drawing the path

- Verify the acting principal and applicable direct/inherited grants.
- Verify complete operations and unrestricted collection/scope coverage.
- Verify each site's applicability without widening from a hierarchy label.
- Identify independent sufficient routes without borrowing the broad proof.
- Check every shared entry and outgoing site/collection path remains justified.
- Preserve mechanism evidence without inventing execution events or approval.
- Verify new snapshots omit unsupported summaries and preserve surviving routes.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Already-held unrestricted authority and independent restricted route | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Restricted role named Full Administrator | [Rejected shortcut](#rejected-alternative-infer-unrestricted-authority-from-a-role-name) |
| Redundant broad methods | [Considered duplication](#considered-alternative-retain-every-broad-grant-method) |
| Role edit or assignment still required | [Rejected current-rights claim](#rejected-alternative-treat-obtainable-rights-as-already-held) |

The [selected site summary](../proposals/2026-12-08-permission-edge-review.md#selected-site-summary-for-unrestricted-administrators)
records the rule and effects on panels/searches. The current AllPermissions
calculation does not itself verify all selected scope checks; the new calculation
must. The [grant/role study](../research/sccm-execution-permissions.md#what-could-grant-access)
supplies boundary evidence, but exact unrestricted root/scope checks still need
implementation verification. Ordinary role names are insufficient.

