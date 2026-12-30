# SCCM_RunScriptWithApproval

Status: name, non-traversable treatment and chosen-code eligibility selected,
December 16, 2026. The collector does not emit this kind. This is a design
document, not authorization to edit code or schema. Remaining source-read,
evidence and implementation checks still need review.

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
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_Collection |

Non-traversable information about approval-dependent script execution. A
collection may summarize only devices that satisfy the same stated conditions.
It cannot become an attack path through its outgoing membership relationships.
Every actor entering a shared AdminScope must independently qualify for the
informational claim; do not attach one actor's private conditional rights to
another actor merely because their traversable access matches.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

Role-editing script execution uses
[SCCM_ModifyRoleAndRunScript](SCCM_ModifyRoleAndRunScript.md) only when approval
requirements can also be satisfied. When an allowed edit can establish chosen-code
control and execution rights but another person's approval is still needed, use
[SCCM_ModifyRoleAndRunScriptWithApproval](SCCM_ModifyRoleAndRunScriptWithApproval.md).
Do not use this ordinary approval edge to claim obtainable rights are already held.

## Example and rule

- Alice holds a custom SCCM Script Author role over the Production Scripts
  security scope and Script Runner over Servers. These are SCCM roles, not AD
  groups.
- Servers contains Client1 and Client2, both otherwise qualifying clients.
- The observed hierarchy policy requires a different person to approve Alice's
  newly authored or changed code. That approval is not established.
- Bob can only run a fixed approved inventory script and cannot choose its code.

**Rule:** record that Alice can supply chosen code and has the
required execution rights, but still needs approval from another eligible person.
Approval is the missing prerequisite; neither that person's cooperation nor
successful execution is claimed. Bob's prepared-script ability does not qualify
because he cannot supply chosen code. Both code control and execution rights
must already be established before approval-dependent access is recorded.

Alice enters AdminScope through SCCM_HasEffectiveAccess. Its informational
SCCM_RunScriptWithApproval edge may point to Servers because both clients satisfy
the remaining checks. The edge stops attack-path traversal. It does not make
Client1 or Client2 reachable through this route, even when membership edges are
traversable for other justified paths.

The people, roles and proposed output are illustrative. Saved PS1 tests establish
default author-approval separation and approval reset after editing; they do not
demonstrate a future approver accepting Alice's code.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -. SCCM_RunScriptWithApproval .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

There is no complete attack path from Alice to either client through this edge.
The client membership arrows use the proposed device-collection traversal rules;
they do not change the non-traversable approval dependency.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -. SCCM_RunScriptWithApproval .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Script Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Script Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Scripts: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Runner["Script Runner grant: SCCM_RoleAssignment"]
    Grant_Runner -. "SCCM_Contains" .-> Runner["Script Runner: SCCM_SecurityRole"]
    Grant_Runner -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Runner -. "SCCM_Contains" .-> C
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,7,8,9,11,12 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend:

- Solid arrows are traversable in the proposed view; green highlights only Alice's entry into AdminScope.
- The dotted SCCM_RunScriptWithApproval edge is informational and blocks traversal to its destination.
- Other dotted arrows are informational assignments; blue identifies assignments to review for remediation.

Unmodeled supporting facts:

- The actor can supply code and request execution on the named targets after valid approval.
- The observed policy or missing approval authority prevents this actor from completing approval independently.
- Approval of that new or changed code by another eligible person is not established.

Preserve verified membership chains when grants are inherited. Do not invent an
approver identity or add script/approval graph node kinds to complete the picture.
Existing script IDs and versions are evidence where applicable; future authored
objects have no collected ID or version to invent.

## Rejected alternative: make the approval-dependent edge traversable

Making this relationship traversable would let pathfinding treat another person's
future approval as if Alice already had it. That would erase the intended control.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|"SCCM_RunScriptWithApproval: rejected traversability"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red marks the rejected traversable connection. Showing an eligible approver in
supporting evidence would still not establish their cooperation or give Alice
control over their account.

## Rejected alternative: include Run-only access to fixed prepared scripts

Bob can run a fixed inventory script, but cannot supply executable code of his
choice. Recording this relationship for him would imply that another person's
approval is his only missing step, when he also lacks chosen-code control.

```mermaid
flowchart LR
    B["Bob: User; fixed inventory script only"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -. "SCCM_RunScriptWithApproval: rejected claim" .-> C1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red marks the rejected informational relationship. Non-traversable information
must still describe the actor's actual authority accurately. Bob's fixed-script
access alone also does not qualify for SCCM_RunScript.

## Rejected alternative: omit the approval-dependent information entirely

Omission would hide that authoring and execution permissions are already paired
on these targets. The selected informational edge preserves that review context
while keeping approval separation effective in attack paths.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    N["Annotation: approval-dependent access would be hidden"]
    style N fill:#fff0f0,stroke:#c62828,color:#c62828
```

The red annotation is explanatory text, not a proposed graph node kind.

## Before recording the relationship

Apply all of these selected conditions:

- Establish chosen-code control and the execution rights for the actual targets. An unrelated approver must not be assumed to supply missing authoring or target permissions too.
- Establish that approval is genuinely required and has not been independently satisfied for the code that would run. Unknown policy is not proof that approval is required or disabled.
- Keep the granting assignments and their scopes paired. Collection Read alone does not widen Run Script authority.
- Explain which approval step remains outside the actor's established authority. A second group membership is not another authenticated author or approver.
- Preserve the script, version and approval state together where an existing object is involved. An edit can reset approval; an old approval cannot justify changed code.
- Do not infer SCCM_RunScript, device control, privilege-zone reachability or complete code execution from this non-traversable fact.

If a later snapshot establishes a complete route without another person's
unestablished approval, that route may qualify for
[SCCM_RunScript](SCCM_RunScript.md). Do not duplicate the same route under both
kinds as though its approval were both resolved and unresolved. Distinct scripts
may justify distinct complete and approval-dependent explanations on the same
target; retain their evidence separately.

**Remediation:** review whether both authoring and execution permissions are
needed, restrict the contributing assignments where appropriate, and preserve
independent approval. This edge alone does not establish that approval separation
has failed; reviewers must not treat it as confirmed arbitrary code execution.

## Evidence and checks still required

- [Saved approval and script-update results](../research/sccm-execution-permissions.md#script-execution-and-approval).
- [Microsoft script authoring, approval and execution](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts).
- [Complete execution relationship](SCCM_RunScript.md).

Before implementation, verify author-plus-run rights with external approval
missing, excluded Run-only prepared scripts, missing authoring or target rights,
unknown policy, approval reset,
self-approval permitted/forbidden, mixed routes and partial target coverage.
Verify that import, panels, findings and attack-path searches retain the selected
non-traversable meaning, including after a later snapshot changes the facts.
No new live experiment was run for this draft. Evidence fields and schema remain
for separate review.
