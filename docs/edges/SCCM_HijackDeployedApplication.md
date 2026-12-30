# SCCM_HijackDeployedApplication

Status: selected design name. The collector does not emit this edge. The
collection and device rows describe the device scenarios in the proposal.
Workload-specific source checks, exact coverage and the schema remain for review.


| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_HijackDeployedApplication | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | SCCM_Collection |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | User |

Traversable when existing authority lets the actor control chosen code in
application detection code or an installation command and an established scheduled future operation will
execute that changed component on the target.

## Example and rule

- Alice is assigned a custom Application Author SCCM security role over
  Production Apps and an Editors device collection. Verify that the role's actual
  operations let her change application detection code or an installation command.
- An existing deployment reaches Client1 and Client2 through Servers. Client1
  has a verified future operation that will execute the changed component. The
  source data does not establish the same event for Client2.
- Bob can read the object. Neither Read nor the collection membership records
  give Bob permission to change the executable component.

**Rule:** emit SCCM_HijackDeployedApplication from Alice's AdminScope to Client1 when
the complete route qualifies. Use Servers only if every reachable member has
a complete qualifying route. The Editors assignment does not establish where
the existing deployment runs. The example describes the graph design. It does
not report an additional lab result.

A scheduled detection evaluation can run changed detection code even after installation. A changed installation command needs a future installation or reexecution that calls that command. Keep these as separate routes.

## Proposed path and Composition

```mermaid
flowchart TB
    A["Alice · User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_HijackDeployedApplication| T["Client1 · SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| U["Alice · SCCM_AdminUser"]
    U -. "SCCM_HasAssignment" .-> G["Alice's current grant · SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Application Author · SCCM_SecurityRole"]
    G -. "SCCM_Contains" .-> O["Production Apps · SCCM_SecurityScope"]
    G -. "SCCM_Contains" .-> E["Editors · SCCM_Collection"]
    C["Servers · SCCM_Collection"] -->|SCCM_HasMember| T
    C -->|SCCM_HasMember| B["Client2 · SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
    linkStyle 3,5,6 stroke:#1565c0,stroke-width:2px
```

Green highlights the traversable action. Dotted arrows retain grant evidence.
Blue marks grant associations to review. Red marks rejected connections below.
The panel keeps the actual object, deployment, changed component, scheduled
event and execution identity together for every independently verified route.
Within each route, retain alternative complete grants separately. The
[Payroll and Inventory Composition case](../proposals/2026-12-08-permission-edge-review.md#evidence-that-stays-paired)
covers two execution routes on a single edge and two independent grants for
one of those routes.

## Rejected alternative: summarize the whole collection with partial coverage

```mermaid
flowchart LR
    S["SCCM_AdminScope"] -->|"Rejected collection summary"| C["Servers · SCCM_Collection"]
    C -->|SCCM_HasMember| B["Client2 · Future execution unverified"]
    linkStyle 0 stroke:#c62828,stroke-width:2px
```

A historical or incomplete deployment record cannot prove a future run. A
confirmed empty collection also supplies no future execution target.

## Before drawing the path

- Verify the actor's existing code-control permissions and actual object scope.
- Verify the precise target, deployment, event and execution identity.
- Check that the changed component will execute at the established event.
- Distinguish a failed schedule read from confirmed absence. Retain separately
  proven routes and report the coverage gap.
- Verify any additional required step. A hypothetical manual run or future new
  deployment does not supply the established scheduled operation.
- For a user-targeted User endpoint, verify the recipient and applicable
  activity, delivery and future execution conditions individually.

Remove or restrict a contributing grant, or correct the affected deployment
or editable component. Review all independent routes before concluding the
access is gone.

See the [execution and deployment checks](../proposals/2026-12-08-permission-edge-review.md#routes-that-need-separate-table-rows)
and the [saved lab evidence](../research/sccm-execution-permissions.md).
