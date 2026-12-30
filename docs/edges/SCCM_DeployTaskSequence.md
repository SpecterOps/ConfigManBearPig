# SCCM_DeployTaskSequence

Status: selected device-targeted design, including confirmed empty device
collections, December 16, 2026. The collector does not emit this kind. Exact
route checks, evidence fields and schema remain for review; no code or schema
change is approved by this document.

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
| SCCM_AdminScope | SCCM_DeployTaskSequence | SCCM_Collection |
| SCCM_AdminScope | SCCM_DeployTaskSequence | SCCM_ClientDevice |

Selected traversable action for chosen-code control and authority to arrange a
usable task sequence deployment. These rows cover the device-targeted
cases under discussion; they do not approve additional user-targeted endpoint
combinations. Creating a new object is unnecessary when changing and deploying
an existing usable object is sufficient.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

A required deployment role edit uses the selected
[SCCM_ModifyRoleAndDeploy](SCCM_ModifyRoleAndDeploy.md) consequence from AdminScope.
This ordinary action requires complete authority already held; the derived
consequence must retain the required role change and its own complete proof.

A complete deployment route obtained by changing administrator assignments uses
[SCCM_AssignRoleAndDeploy](SCCM_AssignRoleAndDeploy.md). It requires a permitted
existing-role assignment and usable recipient; it does not imply a role-definition
edit, already-held deployment rights or unrestricted site authority. Keep each
route's actual prerequisite and complete boundaries explicit.

## Example and rule

- Alice holds custom SCCM Task Sequence Author and Task Sequence Deployer roles
  over the Production Sequences security scope and Servers device collection.
  These are SCCM role assignments, not AD groups.
- A successful, complete membership read confirms Servers has zero members.
- Alice's own permissions establish control of a runnable command or script step in the task sequence,
  together with authority to arrange its deployment to Servers.
- Bob has only Task Sequence Author over the same scope and collection.

**Rule:** retain Alice's SCCM_DeployTaskSequence edge to Servers. It records
her established authority even though no device is currently a member. Bob's
authoring permission alone does not qualify him for this action.

The panel must state confirmed emptiness and no current device execution
targets. Retain Alice's paired assignments, code-control proof, object scope,
deployment conditions and complete membership observation. Empty membership
supplies none of the required permissions or execution conditions.

Do not infer that Client1 or Client2 will join. Recalculate coverage when a
member appears, checking its execution conditions before exposing a device
path. A failed, missing, filtered or truncated read cannot confirm emptiness.

The people, custom role names and graph output are illustrative. Saved lab work
established sufficient chosen-code deployment permissions on a populated
collection, not this exact empty-collection example or future collector output.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployTaskSequence| C["Servers: SCCM_Collection; confirmed empty"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The selected path ends at the collection. No member or device execution path is
created for this empty case.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployTaskSequence| C["Servers: SCCM_Collection; confirmed empty"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Task Sequence Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Task Sequence Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Sequences: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Task Sequence Deployer grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Task Sequence Deployer: SCCM_SecurityRole"]
    Grant_Deploy -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Deploy -. "SCCM_Contains" .-> C
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6,7,9,10 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend for all diagrams:

- Solid arrows are traversable; green highlights the selected path.
- Dotted arrows are informational assignments.
- Blue identifies assignments to review for remediation.
- Red identifies rejected connections or a missing-result annotation.
- SCCM_IsMappedTo is supporting identity evidence, not a required entry hop.

Unmodeled supporting facts:

- Alice's actual operations and paired assignment boundaries establish both
  code control and authority to arrange the deployment.
- The selected sequence reaches Alice's controlled executable step under the
  planned conditions and can obtain any required content.
- The complete membership observation confirms zero members at the saved time.

Add verified membership chains for inherited grants. Keep object, deployment,
content and event facts as evidence, without introducing additional graph node
kinds. A role name alone does not establish its granted operations.

**Remediation:** remove or restrict a contributing code-control or deployment
assignment. For a built-in role, remove or replace its assignment; assess
independent grants and retained deployments before claiming access is removed.
An empty collection does not remove Alice's deployment authority.

## Case: populated collection

Alice has the same roles, scope and Servers assignment. In this variant Servers
contains Client1 and Client2, and the complete chosen-code deployment capability
qualifies on both. The action can summarize the whole collection:

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployTaskSequence| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Composition retains the paired assignments and both verified members:

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployTaskSequence| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Task Sequence Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Task Sequence Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Sequences: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Task Sequence Deployer grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Task Sequence Deployer: SCCM_SecurityRole"]
    Grant_Deploy -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Deploy -. "SCCM_Contains" .-> C
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8,9,11,12 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Retain the actual execution identity and
conditions for each route. Client SYSTEM execution ends at SCCM_ClientDevice;
SCCM_SameHostAs reaches a verified AD Computer where a match exists. A missing
AD match does not suppress an otherwise supported client execution edge.

Establish that the controlled executable step is enabled and reachable under
the sequence's conditions. Verify its execution identity, required content and
applicable operating environment. Authority to edit the sequence does not by
itself establish control of an independently protected referenced package.

## Case: only Client1 qualifies

With the same role and collection assignments, execution conditions may be
established for Client1 without being established for Client2. Reach only
Client1 individually. This Composition retains both memberships without giving
Alice an attack path through Servers:

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployTaskSequence| C1["Client1: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Task Sequence Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Task Sequence Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Sequences: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Task Sequence Deployer grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Task Sequence Deployer: SCCM_SecurityRole"]
    Grant_Deploy -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Deploy -. "SCCM_Contains" .-> C
    C -->|SCCM_HasMember| C1
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice; execution unestablished"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6,7,9,10 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

A collection summary here would wrongly give Alice a path to Client2:

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|"SCCM_DeployTaskSequence: rejected summary"| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice; execution unestablished"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:3px
```

A disabled step, an unreachable branch or uncontrolled referenced content
cannot establish chosen-code execution merely because the sequence is editable.

## Considered alternative: omit the edge for an empty collection

Omission would avoid displaying a deployment action with no current device
target, but would hide Alice's established deployment authority. The selected
design retains the edge and explains confirmed emptiness in the panel. Omission
is possible but was not selected.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    N["Missing result: Alice can deploy chosen code to empty Servers.<br/>Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Rejected alternative: infer a future member

Client1 is not currently in Servers. Creating a member link because Client1
might join would invent a current device path:

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|SCCM_DeployTaskSequence| C["Servers: SCCM_Collection; confirmed empty"]
    C -->|"SCCM_HasMember: rejected future member"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Rejected alternative: empty membership supplies Bob's missing permission

Bob holds only Task Sequence Author. A complete zero-member result does not
give him deployment authority or make an incomplete permission combination
sufficient:

```mermaid
flowchart LR
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|"SCCM_DeployTaskSequence: rejected missing authority"| C["Servers: SCCM_Collection; confirmed empty"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Before drawing the path

- Establish the acting principal's code control and deployment authority from
  sufficient operations and their own scope and collection boundaries.
- Confirm the controlled step is enabled and reachable, and establish its
  identity, content dependencies and operating-environment requirements.
- Confirm complete membership before summarizing a collection, including a
  successful zero-member observation for the empty case.
- State confirmed emptiness and zero current device targets in the panel,
  retaining the observation time and completeness evidence.
- For populated collections, confirm the complete capability for every
  reachable member. Preserve independently supported individual targets when
  complete coverage cannot be established.
- Keep each route's code, object, execution identity, usable event, permissions
  and prerequisites together; do not borrow another actor's grants.
- Recalculate coverage on membership changes. Verify new members before
  exposing a collection path in the new snapshot.
- Audit other traversable collection entries and exits; no other path may
  convert empty membership or a partial permission into device execution.

The [unrestricted-site summary](../proposals/2026-12-08-permission-edge-review.md#selected-site-summary-for-unrestricted-administrators)
still replaces methods supported only by that broad grant. Independently
granted restricted routes remain under the selected summary rules.
Confirmed emptiness does not waive the established scheduled future operation
required by the corresponding HijackDeployed kind.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Confirmed empty collection | [Example and rule](#example-and-rule), [Proposed paths](#proposed-paths) and [Composition](#composition-and-remediation) |
| Complete populated coverage | [Populated collection](#case-populated-collection) |
| Only Client1 qualifies | [Individual target and rejected Client2 path](#case-only-client1-qualifies) |
| Omit empty authority | [Considered omission alternative](#considered-alternative-omit-the-edge-for-an-empty-collection) |
| Invent a future target | [Rejected future member](#rejected-alternative-infer-a-future-member) |
| Missing deployment authority | [Rejected empty-membership permission inference](#rejected-alternative-empty-membership-supplies-bobs-missing-permission) |

- [Saved sufficient client execution permissions](../research/sccm-execution-permissions.md#what-reached-client-devices).
- [Saved task-sequence execution mechanisms](../research/sccm-execution-triggers.md#task-sequence-reschedule-its-deployment).
- [Selected empty-collection policy and remaining checks](../proposals/2026-12-08-permission-edge-review.md#collection-membership-in-attack-paths).

Before implementation, verify the exact empty-collection capability, sufficient
and insufficient operations, wrong scopes/collections, and complete versus failed
or partial membership observations. Test empty-to-populated and populated-to-empty
imports, an ineligible new member, stale member links, panel text and Composition.
The saved tests demonstrated a command step and specific repeat/rescheduling
routes. Other step types, branches and operating environments need their own
verification.
Saved research concerns PS1 version 5.00.9128.1000 and does not validate future
collector output. No new live experiment was run for this document.

