# SCCM_DeployApplication

Status: selected design, including confirmed empty device collections, December
16, 2026. The collector does not emit this kind. Remaining route checks,
evidence fields and schema need review before implementation.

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
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_Collection |
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_DeviceTargets |
| SCCM_AdminScope | SCCM_DeployApplication | User |

Selected traversable action for controlling application code and arranging its
usable deployment. A collection destination summarizes complete authority over
its reachable members. The confirmed empty device-collection case records
deployment authority without claiming a current device execution target.
User-targeted user execution uses an individually verified AD User destination.

When distinct AdminScopes independently qualify for the same action and effect
on exactly the same devices, they can share a separate `SCCM_DeviceTargets`
node. Follow `SCCM_Targets` from that list to each verified client. Keep each
actor's proof with their own scope's action. Direct action edges are the
baseline until the savings and actor-specific Composition are verified.
[Selected shared target layout](../proposals/2026-11-20-sccm-permission-edges.md#shared-device-targets)

The same confirmed-empty device-collection rule is selected for
[SCCM_DeployBaseline](SCCM_DeployBaseline.md),
[SCCM_DeployPackage](SCCM_DeployPackage.md) and
[SCCM_DeployTaskSequence](SCCM_DeployTaskSequence.md). Each retains its own
chosen-code and deployment requirements. No HijackDeployed future-run
prerequisite is waived by empty membership.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

Required role-editing deployment uses the selected
[SCCM_ModifyRoleAndDeploy](SCCM_ModifyRoleAndDeploy.md) consequence from AdminScope.
It groups verified application, baseline, package/program and task-sequence
routes while keeping complete mechanism-specific proofs. This ordinary Deploy
edge represents authority already held; do not use it alone to hide a required
role edit. The intermediate obtainable-result layout was considered but not selected.

The [four collection coverage diagrams](../proposals/2026-12-08-permission-edge-review.md#four-collection-coverage-diagrams-retained-for-implementation)
are retained implementation cases: a future run on only some members, a smaller
fully qualifying collection, incomplete membership, and unknown future execution
on a known member. Use collection summaries for established complete coverage;
retain independently verified individual targets for exceptions. The package
hijack cases concern SCCM_HijackDeployedPackage, not a waiver of this Deploy
edge's own chosen-code and actor-arranged deployment requirements. Check changes
the actor can make before treating a current setting as a lasting restriction.

A complete deployment route obtained by changing administrator assignments uses
[SCCM_AssignRoleAndDeploy](SCCM_AssignRoleAndDeploy.md). It requires a permitted
existing-role assignment and usable recipient; it does not imply a role-definition
edit, already-held deployment rights or unrestricted site authority. Keep each
route's actual prerequisite and complete boundaries explicit.

Keep this edge if its deployment proof is complete and a separate
deployment-history read fails. Report the affected hijack coverage as unknown.
When a missing read is required for deployment itself, withhold the edge. See the [incomplete-read rule](../proposals/2026-12-08-permission-edge-review.md#unknown-conditions-and-accepted-assumptions).

## Example and rule

- Alice holds the SCCM Application Author and Application Deployment Manager
  roles over the Production Apps security scope and Servers device collection.
- A successful, complete membership read confirms Servers has no members.
- Alice's actual permissions establish control of application code and authority
  to arrange its deployment to Servers. Role names alone are insufficient.
- Bob holds only Application Author over the same scope and collection.

**Rule:** retain Alice's SCCM_DeployApplication edge to Servers even though the
collection is empty. The edge records her deployment authority. It does not
establish execution on Client1, Client2 or a hypothetical future member.

The panel must state that Servers is confirmed empty and has no current device
execution targets. Retain the membership observation, granting assignments,
application scope, code-control evidence and deployment conditions. Empty
membership supplies none of the missing permissions; Bob still lacks this edge.

A failed, missing, restricted or truncated membership read cannot confirm
emptiness. Withhold an unsupported whole-collection summary and retain only
independently supported individual targets. Recalculate coverage when membership
changes; a new member must satisfy the ordinary execution checks before a
collection path can reach it.

These people and graph outputs are illustrative. Saved lab work demonstrated
chosen-code deployment permissions on a populated collection; this empty-case
graph rule is an owner-selected design awaiting implementation checks.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection; confirmed empty"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The path ends at Servers. There are no outgoing member links or inferred future
devices in this case.

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection; confirmed empty"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Application Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Application Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Apps: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Application Deployment Manager grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Application Deployment Manager: SCCM_SecurityRole"]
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

- Alice's own assignments establish code control within Production Apps and
  authority to arrange a usable application deployment to Servers.
- The complete membership observation confirms zero members, with its time and
  collection identity retained.
- Application and deployment details remain evidence; this picture introduces
  no application or deployment node kinds. The selected scope and assignment
  nodes represent the supporting grants.

Add verified membership chains when grants are inherited. A role name does not
replace its collected operations and paired assignment boundaries.

**Remediation:** remove or restrict a contributing authoring or deployment
assignment. Built-in roles require removing or replacing their assignments;
check alternative grants and retained objects/deployments before claiming access
has been removed. Making the collection empty does not remove this authority.

## Case: populated device collection or individual device

In this variant Alice has the same roles, scope and collection assignment, but
Servers contains Client1 and Client2. A collection path is allowed only when her
complete capability supports both clients. Preserve initial execution rights,
code control, usable deployment conditions and independent routes separately.
The [populated worked example](../proposals/2026-11-20-sccm-permission-edges.md#worked-example-sccm_deployapplication)
shows the selected whole-collection path and its Composition.

If execution conditions are established only for Client1, reach Client1
individually. The following Composition shows that narrower result; Client2's
membership is retained but supplies no attack path from Alice.

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Application Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Application Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Apps: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Application Deployment Manager grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Application Deployment Manager: SCCM_SecurityRole"]
    Grant_Deploy -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Deploy -. "SCCM_Contains" .-> C
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice; execution unestablished"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6,7,9,10 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

For client SYSTEM execution, the destination is SCCM_ClientDevice, followed by
SCCM_SameHostAs where an AD Computer match is verified. Device-targeted execution
as the logged-in user keeps the same client destination, with initial user
rights, session conditions and the accepted possible local escalation stated in
the panel. An absent AD match does not suppress supported client execution.

Do not route Alice through Servers when only Client1 qualifies:

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|"SCCM_DeployApplication: rejected summary"| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| C2["Client2: SCCM_ClientDevice; execution unestablished"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Composition when actors share an AdminScope

- Alice gets Application Author and Application Deployment Manager through
  the Application Operators AD group. The SCCM grants cover Production Apps
  and Servers. Client1 is in Servers.
- Alice can choose the application code and arrange deployment to Client1.
  Assume the application and delivery checks establish SYSTEM execution.
- Bob has separate direct SCCM grants that independently establish the same
  path. Assume their complete calculated access matches, so both enter the
  same AdminScope. The people, grants, and rendered graph are illustrative.

**Selected path for Alice.** Show the two grants together. The author grant
explains control of the code. The deployment grant and membership explain how
the deployment reaches Client1.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Shared SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    A -->|MemberOf| G["Application Operators: AD Group"]
    G -->|SCCM_IsMappedTo| U["Application Operators: SCCM_AdminUser"]
    U -. SCCM_HasAssignment .-> W["Author grant: SCCM_RoleAssignment"]
    U -. SCCM_HasAssignment .-> P["Deployment grant: SCCM_RoleAssignment"]
    W -. SCCM_Contains .-> R1["Application Author: SCCM_SecurityRole"]
    P -. SCCM_Contains .-> R2["Application Deployment Manager: SCCM_SecurityRole"]
    W -. SCCM_Contains .-> O["Production Apps: SCCM_SecurityScope"]
    P -. SCCM_Contains .-> O
    W -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    P -. SCCM_Contains .-> C
    C -. SCCM_HasMember .-> D
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
    linkStyle 2,4,5 stroke:#1565c0,stroke-width:2px
```

- Solid arrows are traversable.
- Dotted arrows show supporting information.
- Green marks the selected path.
- Blue marks the AD membership and SCCM grants to review.

**What to show for each route**

1. **Code control and deployment authority.** Identify the actor, the applicable
   direct or inherited grants, and the role, collection, and scope on each grant.
   Explain how the grants let the actor choose the code and arrange deployment.
2. **Target and execution.** Explain why this device qualifies, what starts the
   deployment, which account runs the code, and any material delivery or
   execution conditions. Keep the application and trigger details with the route.
   For a confirmed empty collection, show deployment authority and zero current
   device targets.
3. **What to change.** Identify the grant or membership responsible. If Alice
   can deploy through another independently sufficient route, show it separately.
   Group alternative complete grant proofs under the route they support.

**Opening the shared edge.** When the reviewer selects Alice's path, show her
group membership and grants. Bob's path should show his direct grants. When the
shared edge is opened on its own, label the proofs by actor or let the reviewer
choose an actor if the panel supports that. The `SCCM_HasEffectiveAccess` entry
edge already identifies the actor and can serve as an entry to that evidence.
Verify how these views work in BloodHound before choosing the panel implementation.

**Remediation.** Remove or restrict the grant or membership shown in Alice's
proof. Bob can keep his path through his direct grants. Review the other routes
shown for Alice before claiming she has lost deployment access.

## Case: user-targeted execution as a user

In this separate variant, Alice's Application Author and Application Deployment
Manager assignments cover Production Apps and a Recipients user collection.
Bob is a verified AD User in Recipients. His qualifying client-derived activity
is within seven days of the saved snapshot, and the other application, delivery
and user-execution conditions pass. Reach Bob individually and retain the
supporting client and exact activity/observation times in the explanation.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| B["Bob: User"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Composition retains the user membership as informational evidence:

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_DeployApplication| B["Bob: User"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_HasAssignment" .-> Grant_Author["Application Author grant: SCCM_RoleAssignment"]
    Grant_Author -. "SCCM_Contains" .-> Author["Application Author: SCCM_SecurityRole"]
    Grant_Author -. "SCCM_Contains" .-> ScopeEvidence0["Production Apps: SCCM_SecurityScope"]
    Grant_Author -. "SCCM_Contains" .-> C["Recipients: SCCM_Collection"]
    AU -. "SCCM_HasAssignment" .-> Grant_Deploy["Application Deployment Manager grant: SCCM_RoleAssignment"]
    Grant_Deploy -. "SCCM_Contains" .-> Deploy["Application Deployment Manager: SCCM_SecurityRole"]
    Grant_Deploy -. "SCCM_Contains" .-> ScopeEvidence0
    Grant_Deploy -. "SCCM_Contains" .-> C
    C -. SCCM_HasMember .-> B
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6,7,9,10 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

The activity and executable deployment conditions are supporting facts, not
extra graph nodes. Exactly seven days qualifies under the selected policy;
future sign-in is still conditional. Retain qualifying paths with
--disable-possible-edges. Raw user membership alone does not qualify Bob and
does not establish control of a computer.

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|"SCCM_DeployApplication: rejected user shortcut"| C["Recipients: SCCM_Collection"]
    C -->|"SCCM_HasMember: rejected execution inference"| B["Bob: User; no qualifying client evidence"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Considered alternative: omit the edge until the collection gains a member

Omitting the edge would avoid showing a deployment action with no current device
target. It would also hide Alice's established deployment authority. The selected
design keeps that authority visible and states the confirmed empty membership
in the panel. This alternative is possible, but was not selected.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    N["Missing result: Alice can deploy chosen code to empty Servers.<br/>Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Rejected alternative: infer a future device from the empty collection

Client1 is not currently a member. Alice's authority to deploy to Servers does
not establish that Client1 will join or be eligible. Inventing the member link
would give Alice an unsupported device path.

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|SCCM_DeployApplication| C["Servers: SCCM_Collection; confirmed empty"]
    C -->|"SCCM_HasMember: rejected future member"| C1["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

## Coverage and related considered alternatives

The linked cases retain their own explanations and diagrams in the design:

| Case or alternative | Explanation |
|---|---|
| Confirmed empty collection; omit its edge; infer a future member | The worked case and two alternatives above |
| Populated collection and direct client; partial coverage | The populated case above and the [whole-collection worked case](../proposals/2026-11-20-sccm-permission-edges.md#worked-example-sccm_deployapplication) |
| Device-targeted user execution and user-targeted user execution | The destination cases above and [targeting distinctions](../proposals/2026-11-20-sccm-permission-edges.md#user-context-destinations-depend-on-how-the-deployment-is-targeted) |
| Direct Windows-principal output | [Valid alternative, rejected to keep one output layout](../proposals/2026-11-20-sccm-permission-edges.md#rejected-alternative-direct-windows-principal-execution-output) |
| Put Alice's combined permissions on the shared author role | [Would give Bob Alice's additional rights](../proposals/2026-11-20-sccm-permission-edges.md#rejected-alternative-put-alices-combined-permissions-on-application-author) |
| Use a shared role as a traversable scope summary | [Would lose each actor's collection boundary](../proposals/2026-11-20-sccm-permission-edges.md#rejected-alternative-use-a-shared-role-as-a-traversable-scope-summary) |
| Open the deployment path from a shared AdminScope | [Actor-specific Composition](#composition-when-actors-share-an-adminscope) |
| Deployment permission without chosen-code control | [Does not establish this execution capability](../proposals/2026-11-20-sccm-permission-edges.md#rejected-alternative-equate-deployment-permission-with-arbitrary-system-execution) |
| Check each role without combining Alice's grants | [Would miss the complete combined capability](../proposals/2026-11-20-sccm-permission-edges.md#rejected-alternative-check-each-role-without-combining-alices-permissions) |

## Before drawing the path

- Establish chosen-code control and deployment authority from the acting
  principal's own sufficient assignments and their correct boundaries.
- Establish a supported authoring or modification route; Create is unnecessary
  when modifying a usable application and deploying it is sufficient.
- Confirm complete membership before using a collection summary. An empty
  returned list alone cannot prove the collection is empty.
- State confirmed emptiness and no current device targets in the panel. Retain
  observation time and proof of the complete membership read.
- For a populated collection, establish the full execution capability for every
  reachable member; otherwise retain only independently qualifying targets.
- Preserve the executable content, identity, event and prerequisites together
  for each independent route. An installed application or historical deployment
  is insufficient by itself.
- Recalculate membership and coverage together in later collector runs. Verify that
  removed member paths disappear and newly added members cannot use an old
  summary without fresh qualification.
- Check all other traversable paths out of the collection. Confirmed emptiness
  must not produce a device path through containment or other relationships.

The selected unrestricted-site summary may omit a method supported only by its
broad grant, as described in the [review](../proposals/2026-12-08-permission-edge-review.md#selected-site-summary-for-unrestricted-administrators).
Empty membership does not create a second exception to that summary policy.
It also does not supply the scheduled future operation required for
SCCM_HijackDeployedApplication.

## Evidence and checks still required

- [Saved client execution permission results](../research/sccm-execution-permissions.md#what-reached-client-devices).
- [Application targeting and permission comparisons](../research/sccm-user-targeted-deployments.md#permission-results).
- [Known-client routes and limitations](../research/sccm-user-targeted-deployments.md#paths-with-a-known-computer).
- [Selected collection rules and remaining checks](../proposals/2026-12-08-permission-edge-review.md#collection-membership-in-attack-paths).

Verify the exact empty-collection authoring/deployment capability, sufficient and
insufficient permissions, complete zero-member observations, partial reads and
membership-read failures. Check empty-to-populated and populated-to-empty imports,
including an ineligible new member and members absent from a new snapshot. Inspect
the actual panel and Composition. Saved experiments support permission and
execution boundaries on PS1 version 5.00.9128.1000; they do not validate these
future graph calculations. No new live test was run for this document.
