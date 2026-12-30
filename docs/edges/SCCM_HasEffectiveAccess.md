# SCCM_HasEffectiveAccess

Status: selected design, including layout B's distinction between source grants
and calculated permissions. The collector does not emit this kind. Exact source
fields, identity rules and schemas still need review before implementation.
Supporting names/endpoints are selected as SCCM_HasAssignment and SCCM_Contains.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Group | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Computer | SCCM_HasEffectiveAccess | SCCM_AdminScope |

Selected traversable entry from a verified Windows principal to its calculated
effective permissions. SCCM_RoleAssignment keeps each source grant's role,
assigned collections and security scopes together. SCCM_AdminScope represents
effective permissions after combining all grants applicable to the actor,
including grants from group-backed SCCM_AdminUser records.

Role, scope, collection and assignment support is informational. This entry does
not imply every permission comes from one administrator record or one grant.
The selected supporting connections are [SCCM_HasAssignment](SCCM_HasAssignment.md)
and [SCCM_Contains](SCCM_Contains.md). Contains means a reference to a component of
the source grant, not ownership of that component or an executable capability.
These selections do not register new kinds in the implemented schema.

## Assignment ownership

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

Include the owning administrator record in the assignment's identity. Matching
role, collection and scope sets alone cannot identify a grant across owners.
Exact source fields and treatment of repeated records under one owner remain
subject to source verification; this decision does not invent a native grant ID.

**Example:** Alice and Bob each have their own SCCM_AdminUser record. Both hold
Application Author over Servers and Production Apps. These are separate grants,
even though they reference the same role, device collection and security scope.
Removing Alice's grant leaves Bob's intact. This example illustrates ownership,
not a complete application-execution capability.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. "SCCM_HasAssignment" .-> GA["Alice's grant: SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Application Author: SCCM_SecurityRole"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> C
    GA -. "SCCM_Contains" .-> S["Production Apps: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> S
    linkStyle 0,4,6 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

All connections above are informational and non-traversable. Blue highlights
Alice's grant associations to review; Bob's separate associations survive.
Changing the shared role definition itself can affect both grants where that
role is editable. A shared reference does not make grant removal shared.

**Rejected alternative: share one assignment node across administrators.**

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. "SCCM_HasAssignment: rejected shared ownership" .-> G["Shared grant: SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. "SCCM_HasAssignment: rejected shared ownership" .-> G
    linkStyle 0,1 stroke:#b3261e,color:#b3261e,stroke-width:2px
```

The red dotted connections show the rejected representation. It could represent
a reusable permission template if ownership and independent changes were modeled
elsewhere. That is not this node's purpose. Here, a shared node or collection/scope
association would obscure which administrator's actual grant must change.

## Example and rule

- Alice belongs to the AD Application Authors and Deployment Operators groups.
  Bob belongs only to Application Authors.
- SCCM has an SCCM_AdminUser record for each group and no individual record for
  Alice. Application Authors holds Application Author; Deployment Operators
  holds Application Deployment Manager. These are SCCM roles assigned to groups.
- Each source role grant covers Production Apps and Servers. Servers contains
  Client1 and Client2; assume all chosen-code, deployment and SYSTEM execution
  conditions qualify on both.
- Alice's verified memberships establish that both grants apply to her. Neither
  group alone supplies the complete application-deployment capability.

**Rule:** connect Alice to the AdminScope calculated from her applicable grants.
Keep the two original RoleAssignment nodes and their own role, scope and
collection connections visible in Composition. Do not give Bob or either group
Alice's combined capability.

Alice needs no invented SCCM administrator record. The acting User supplies
the identity for the calculated result; the group-backed records supply the
source evidence. The calculation, not ordinary traversal through two grants,
establishes that Alice has both required permissions.

The people, memberships and proposed output are illustrative. Saved lab studies
established sufficient SCCM permission combinations; this exact cross-group
example and future graph calculations still require validation.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|MemberOf| Authors["Application Authors: Group"]
    A -->|MemberOf| Deployers["Deployment Operators: Group"]
    B["Bob: User"] -->|MemberOf| Authors
    Authors -->|SCCM_IsMappedTo| AU["Authors record: SCCM_AdminUser"]
    Deployers -->|SCCM_IsMappedTo| DU["Deployers record: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Author grant: SCCM_RoleAssignment"]
    DU -. "SCCM_HasAssignment" .-> GD["Deployment grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> AR["Application Author: SCCM_SecurityRole"]
    GD -. "SCCM_Contains" .-> DR["Application Deployment Manager: SCCM_SecurityRole"]
    GA -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    GD -. "SCCM_Contains" .-> SC
    GA -. "SCCM_Contains" .-> C
    GD -. "SCCM_Contains" .-> C
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4,5,9,10,13,14,15,16 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend for all diagrams:

- Solid arrows are traversable; green highlights the selected attack path.
- Dotted arrows are informational support, not paths that combine permissions.
- Blue identifies source grants, associations or memberships to review for remediation.
- Red identifies a rejected connection.
- SCCM_HasAssignment and SCCM_Contains are selected, unimplemented support kinds.

Unmodeled supporting facts:

- Verified membership and administrator identity evidence establishes ownership
  of each contributing grant; an unrelated administrator record is not an input.
- The authoring grant supplies chosen code within its own object scopes, while
  the deployment grant supplies the required target authority.
- The application, delivery, identity and usable execution event qualify on both
  clients. These facts are evidence, not new application or deployment nodes.
- No verified AD Computer match is assumed for either example client. Add
  SCCM_SameHostAs to Composition when such a match is established.

**Remediation:** remove or restrict a contributing SCCM grant, its applicable
scope/collection association, or a verified membership supplying that grant.
Removing Alice's membership affects her inherited route; changing a group grant
can affect all its qualifying members. Check alternative routes and retained
deployments before claiming access is removed.

## Case: a group independently supplies the complete capability

In this separate example, the AD Operations group has both required SCCM role
assignments over Production Apps and Servers. Each actor able to traverse its
membership path qualifies for the outgoing capability under the verified SCCM
rules. The group can enter a calculated AdminScope, and its members can follow
their native MemberOf paths.

```mermaid
flowchart LR
    A["Alice: User"] -->|MemberOf| G["Operations: Group"]
    G -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Composition retains both assignments owned by that group's administrator record:

```mermaid
flowchart TB
    A["Alice: User"] -->|MemberOf| G["Operations: Group"]
    G -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    G -->|SCCM_IsMappedTo| AU["Operations record: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Author grant: SCCM_RoleAssignment"]
    AU -. "SCCM_HasAssignment" .-> GD["Deployment grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> AR["Application Author: SCCM_SecurityRole"]
    GD -. "SCCM_Contains" .-> DR["Application Deployment Manager: SCCM_SecurityRole"]
    GA -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    GD -. "SCCM_Contains" .-> SC
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GD -. "SCCM_Contains" .-> C
    C -->|SCCM_HasMember| C1
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4,5,8,9,10,11 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

A group's independent result must not include additional permissions held
privately by Alice. Retain separately justified actor-specific combinations
where needed. Shared results must remain safe for every traversable actor and
later membership imports, as required by the
[general group-path rules](../proposals/2026-12-16-general-graph-design-principles.md#shared-group-paths-when-grants-cannot-be-overridden-by-a-deny).

## Case: a verified Computer principal

The selected Computer source applies only when the source identity and its
sufficient SCCM authority are verified. In this hypothetical case PS1-PSS$ owns
a custom Application Operator assignment over Production Apps and Servers that
contains the complete authoring and deployment permissions. The exact native
computer-account authorization and source coverage still require verification;
a hostname or service location alone cannot establish this case.

```mermaid
flowchart LR
    P["PS1-PSS$: Computer"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Its Composition has the same source-grant/result distinction:

```mermaid
flowchart TB
    P["PS1-PSS$: Computer"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    P -->|SCCM_IsMappedTo| AU["Verified computer record: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Operator grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Application Operator: SCCM_SecurityRole"]
    GA -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Retain native verified identity types. Concrete local Windows principal types
and their entry relationships remain a separate unresolved part of the design;
this document does not register new local-account kinds.

## Rejected alternative: give a contributing group Alice's combined result

In the main case, Application Authors supplies authoring only. Bob can follow
its membership paths. A complete deployment result attached to that group would
give Bob authority that depends on Alice's separate Deployers membership.

```mermaid
flowchart LR
    B["Bob: User"] -->|MemberOf| G["Application Authors: Group"]
    G -->|"SCCM_HasEffectiveAccess: rejected combined result"| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Considered alternative: require an SCCM_AdminUser entry hop

A record-start path can describe authority wholly supplied by one verified
administrator record. It was not selected as the required layout because Alice
may combine two group records and have no individual record. Do not create a
personal SCCM_AdminUser merely to fit that path shape:

```mermaid
flowchart LR
    A["Alice: User; no individual SCCM record"] -->|"SCCM_IsMappedTo: rejected invented record"| AU["Invented Alice record: SCCM_AdminUser"]
    AU -->|"SCCM_HasEffectiveAccess: rejected mandatory hop"| S[SCCM_AdminScope]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:3px
```

The principal entry and the supporting records remain distinct. A native
SCCM_AdminUser record is never manufactured by the calculation.

## Rejected alternative: traverse raw role assignments as complete access

Grant A supplies authoring only. Traversing that grant cannot require the actor
to hold grant B before continuing. Giving grant A a deployment action would
let Bob obtain Alice's combined capability:

```mermaid
flowchart LR
    B["Bob: User"] -->|MemberOf| G["Application Authors: Group"]
    G -->|SCCM_IsMappedTo| AU["Authors record: SCCM_AdminUser"]
    AU -->|"Assignment support: rejected traversal"| GA["Author grant: SCCM_RoleAssignment"]
    GA -->|"SCCM_DeployApplication: rejected incomplete capability"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 2,3 stroke:#c62828,color:#c62828,stroke-width:3px
```

RoleAssignment remains informational even when one source grant is independently
sufficient. Emit the verified action through the calculated AdminScope.

## Case: actors share an identical complete result

- Alice inherits the custom SCCM role Application Operator through the
  Application Operators AD group. Bob has a separate direct grant of that role.
  Both grants cover the Servers device collection and the Production Apps
  security scope.
- For this illustration, each actor's verified grant independently supplies
  chosen-code control and deployment authority. Servers contains Client1 and
  Client2; both satisfy all application execution conditions.
- Their complete calculated results match, including deployment to Client1 and
  Client2 with the same SYSTEM execution rights, timing, and other conditions.
  Neither actor has an additional action or a different informational claim.
  These identities, custom-role contents and graph outputs are illustrative.

**Rule:** Alice and Bob may share one AdminScope. Compare the entire calculated
result within the correct SCCM hierarchy, not merely matching role names or one
common action. Keep each actor's proof paired with that actor. Different grant
contents can establish equivalent results, but one actor's proof must not fill
a gap in the other's permissions.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Shared complete result: SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Composition and remediation.** This comparison shows both source grants. For
the selected path from Alice to Client1, Composition must identify Alice's
membership and the group's grant. Bob's direct grant explains Bob's own path.

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Shared complete result: SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    A -->|MemberOf| G["Application Operators: AD Group"]
    G -->|SCCM_IsMappedTo| AU["Application Operators: SCCM_AdminUser"]
    B -->|SCCM_IsMappedTo| BU["Bob: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Group grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Application Operator: SCCM_SecurityRole"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> C
    GA -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> SC
    C -. SCCM_HasMember .-> C1
    linkStyle 0,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,6 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid arrows are traversable.
- Dotted arrows show supporting information.
- Green marks Alice's selected path to Client1.
- Blue marks the membership and source grant to review.

**Remediation.** Remove Alice's qualifying membership or restrict the group's
grant in SCCM. Changing the group grant can affect other members. Bob's direct
grant still supports his route. Check any other grants Alice can use before
concluding that her access is gone. In the next snapshot, remove Alice's entry
to the shared result if her remaining access differs.

### Rejected alternative: share unequal results because one action matches

In this variant Alice also has a complete RunScript capability on Client1; Bob
does not. Their results differ, even though both can deploy applications.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Unequal results merged: SCCM_AdminScope"]
    B["Bob: User"] -->|"SCCM_HasEffectiveAccess: rejected sharing"| S
    S -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
    S -->|"SCCM_RunScript: unsupported for Bob"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 1,3 stroke:#c62828,color:#c62828,stroke-width:2px
```

Red marks the rejected sharing and the action it would wrongly expose to Bob.
Use separate AdminScopes for their different complete results. Sharing only the
common subset is deferred; it would complicate identity, proof and update rules.
The same restriction applies when a material execution condition differs or an
informational outgoing claim is true for only one actor.

### Rejected alternative: keep one AdminScope per principal for identical results

Separate scopes repeat outgoing actions when the complete results match.
Keep each actor's proof on its own route into the shared scope. Verify that
Composition shows the right grants for the selected actor, action, and target.
[Standalone AdminScope decision](../proposals/2026-12-29-sccm-adminscope-per-principal.md)

## Case: an actor's permissions change after sharing

- Alice and Bob initially share one AdminScope. Each independently qualifies
  for DeployApplication and RunScript on Client1 under matching conditions.
- Each has separate custom Application Operator and Script Operator role grants
  over Servers and Production Objects. Assume all chosen-code, approval and
  execution checks qualify for the corresponding action on Client1.
- A later successful, complete observation confirms removal of Alice's
  Application Operator grant. Her Script Operator grant remains; Bob's two
  independent grants remain. This is an illustrative design case, not a lab test.

**Selected rule:** recalculate each actor's complete result. Remove Alice's
obsolete HasEffectiveAccess entry to the original result. Reuse a matching
AdminScope for her remaining complete result if one exists; otherwise create
one. Bob keeps the original result while its complete capabilities remain
independently established for him. Treat an AdminScope as a particular result,
not a mutable permission bucket belonging to whichever actor changed last.

**Selected paths after the confirmed change**

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| SA["RunScript result: SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| SB["Original DeployApplication + RunScript result: SCCM_AdminScope"]
    SA -->|SCCM_RunScript| C["Client1: SCCM_ClientDevice"]
    SB -->|SCCM_RunScript| C
    SB -->|SCCM_DeployApplication| C
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Composition after the change**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| SA["RunScript result: SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| SB["Original result: SCCM_AdminScope"]
    SA -->|SCCM_RunScript| C["Client1: SCCM_ClientDevice"]
    SB -->|SCCM_RunScript| C
    SB -->|SCCM_DeployApplication| C
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    B -->|SCCM_IsMappedTo| BU["Bob: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> AS["Alice's remaining script grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> BS["Bob's script grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> BD["Bob's deployment grant: SCCM_RoleAssignment"]
    AS -. "SCCM_Contains" .-> SR["Script Operator: SCCM_SecurityRole"]
    BS -. "SCCM_Contains" .-> SR
    BD -. "SCCM_Contains" .-> DR["Application Operator: SCCM_SecurityRole"]
    AS -. "SCCM_Contains" .-> COL["Servers: SCCM_Collection"]
    BS -. "SCCM_Contains" .-> COL
    BD -. "SCCM_Contains" .-> COL
    AS -. "SCCM_Contains" .-> SC["Production Objects: SCCM_SecurityScope"]
    BS -. "SCCM_Contains" .-> SC
    BD -. "SCCM_Contains" .-> SC
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 7,13,16 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Solid arrows are traversable; green highlights the selected paths. Dotted
connections are informational. Blue highlights Alice's remaining script grant
associations to review if that access must also be removed. Her removed
application grant and obsolete entry are absent from this desired later graph.
Collection and scope references preserve grant boundaries; this case asserts
only Client1 execution coverage, not a whole-collection summary.

Unmodeled supporting facts: the complete later observation confirms the grant
removal; the custom roles supply the corresponding chosen-code and execution
permissions; the same target and timing checks still pass for each retained
route. Recheck all independent grants before concluding Alice lost deployment.
Bob's independent grants are not remediation of Alice's remaining script access.

### Rejected alternative: leave the changed actor on the old result

```mermaid
flowchart LR
    A["Alice after deployment grant removal: User"] -->|"SCCM_HasEffectiveAccess: obsolete entry"| S["Old shared result: SCCM_AdminScope"]
    S -->|"SCCM_DeployApplication: unsupported for Alice"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:2px
```

Red marks the obsolete entry and unsupported action. Bob's surviving proof
cannot justify Alice's old entry. Conversely, removing deployment from the
shared result for Alice would wrongly erase Bob's still-supported route. Never
change a shared result's capabilities for one actor while leaving others
attached without recalculating their complete results.

**Incomplete observations:** an incomplete read leaves the affected coverage
unknown. Keep independently verified routes and report the evidence gap. Each
collector run emits its own assessment. BloodHound reconciliation and history
are outside the scope of this edge definition.

**Required future checks:** compare independent run outputs for confirmed grant
removal, retained independent grants, actors gaining permissions, and failed or
partial reads. Verify that the new snapshot omits Alice's unsupported route
and retains Bob's independently verified route.

## Before drawing the path

- Verify the acting principal's native identity and the matching administrator
  records; do not guess a SID or classify a computer as a user from its name.
- Verify each direct or inherited grant belongs to the actor, including all
  required nested memberships. Do not combine arbitrary SCCM_AdminUser records.
- Preserve each RoleAssignment's source record, role, collections and scopes.
  Do not broaden one operation using another grant's unrelated boundary.
- Preserve multiple assigned collections/scopes together when they belong to
  one source grant. Distinguish same-role grants from different source records;
  verify native grouping instead of inventing a grant for every combination.
- Calculate complete effective permissions before emitting the entry and its
  outgoing actions. Script approval, execution identity, usable events and
  role-change prerequisites remain action-specific checks.
- Keep informational approval-dependent claims actor-correct when sharing
  AdminScope nodes, as well as traversable capabilities.
- Keep source assignments and their supporting links non-traversable. Expose
  complete alternative proofs separately so one grant's removal does not hide
  a surviving sufficient combination.
- Handle incomplete identities, grants, scopes or membership as evidence gaps.
  Retain source facts and make the gap visible without inventing effective access.
- Test membership changes across independent snapshots and verify each output
  against its own collected grants.

Current AdminScope authority can support the four selected
[role-modification consequences](../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences).
These edges expose verified obtainable actions while retaining the required edit;
they do not grant a direct HasEffectiveAccess entry to hypothetical post-edit
rights or turn raw SecurityRole/RoleAssignment support into traversal.

A [distinct unrestricted role-edit summary](../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
can originate at the current AdminScope after its complete obtainable authority
is verified. Keep the required edit explicit and retain independent narrow
routes; do not connect the actor directly to hypothetical already-held rights.

## Coverage and evidence

| Case | Explanation |
|---|---|
| User combines group grants without a personal administrator record | [Example](#example-and-rule) and [Composition](#composition-and-remediation) |
| Identical complete results, separate source grants | [Sharing case](#case-actors-share-an-identical-complete-result) |
| One scope per actor despite identical complete results | [Rejected separate scopes and their Composition](../proposals/2026-12-29-sccm-adminscope-per-principal.md#rejected-alternative-separate-scopes-for-identical-access) |
| Unequal results or only an overlapping subset | [Rejected sharing](#rejected-alternative-share-unequal-results-because-one-action-matches) |
| Permissions change after sharing | [Recalculation and changed entries](#case-an-actors-permissions-change-after-sharing) |
| A group independently qualifies | [Group case](#case-a-group-independently-supplies-the-complete-capability) |
| Verified Computer principal | [Computer case](#case-a-verified-computer-principal) |
| Borrow Alice's private grant for a group | [Rejected shared result](#rejected-alternative-give-a-contributing-group-alices-combined-result) |
| Require or invent a personal SCCM administrator record | [Record-start alternative](#considered-alternative-require-an-sccm_adminuser-entry-hop) |
| Traverse one partial assignment as a complete action | [Rejected raw-assignment path](#rejected-alternative-traverse-raw-role-assignments-as-complete-access) |

- [Actor entry and paired grant requirements](../proposals/2026-11-20-sccm-permission-edges.md#sccm_adminscope-entered-directly-from-the-acting-principal).
- [Group combinations without invented group powers](../proposals/2026-11-20-sccm-permission-edges.md#combining-group-permissions-without-inventing-group-powers).
- [Selected RoleAssignment layout](../proposals/2026-12-08-permission-edge-review.md#selected-role-assignment-nodes).
- [Saved sufficient SCCM permission combinations](../research/sccm-execution-permissions.md#what-reached-client-devices).

Before implementation, verify direct User, independently sufficient Group,
cross-group User and verified Computer entries; missing personal records;
nested/incomplete membership; wrong role/scope/collection pairing; and unrelated
administrator records. Verify Composition rendering and each snapshot's output
after grant or membership removal. Saved PS1 research does not validate these
future calculations or every native identity case. No new live experiment was
run for this document.

