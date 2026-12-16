# SCCM permission-based edge documentation and design

Status: design record, December 8, 2026. The new permission calculations and
relationship kinds described here are not implemented or registered in the
shipped schema. This document records the discussion for
[custom-role permissions](../../.tickets/feature-individual-permissions-port-from-powershell-Ope-rhzx.md) and
[administrative delegation](../../.tickets/task-sccm-edge-composition-property-admin-user-assignallpermissions-ga-ope-a214.md), within the
[completion plan](../superpowers/plans/2026-11-09-sccm-extension-completion.md).
It does not authorize code changes or replace the final schema review.

The owner agreed to include existing-deployment paths, the four execution
categories and traversal behavior, the distinction between holding and granting
administration, Add-only delegation, role modification and combinations of
permissions inherited through AD groups. Effective access starts with the
verified acting Windows principal, including host-local users/groups where
their authority is established. The principal enters SCCM_AdminScope directly;
SCCM records and assignments explain its source. The model is now being
designed from scratch: existing relationship shapes and collection behavior are
not compatibility requirements. Use one permission calculation, not separate
old/new rules. Retain the agreed built-in-role remediation information. Final
evidence properties, route checks and schema still need review before coding.

The selected design uses one calculated SCCM_AdminScope output for SCCM
permission-based attack paths. A verified Windows principal enters its
administrative scope through SCCM_HasEffectiveAccess; action relationships then
reach a qualifying collection or specific target. SCCM_AdminUser records and
paired assignments remain supporting evidence rather than a required entry hop.
Direct principal-to-target output and a Direct/AdminScope CLI choice are not
part of the selected design. Keep an independent expected-capability list for
correctness checks and measure the emitted graph's size and resource use.

The owner selected explicit execution and delegation relationships instead of
the seven role-named attack shortcuts. Preserve built-in role names, actual
assignments and removal guidance as supporting evidence. SCCM_AllPermissions
keeps its separate meaning of administration already held. Verified unrestricted
administrators use this site-level summary instead of individual methods
supported only by the same broad grant. Retain the methods' explanations and
checks as evidence, and preserve independently granted restricted routes that
would survive removal of the broad grant. The
[review and refinement proposal](2026-12-08-permission-edge-review.md)
records this decision and the remaining topics under discussion.

The selected application action names are now SCCM_DeployApplication and
SCCM_HijackDeployedApplication. HijackDeployed requires an existing deployment
with an established scheduled future operation capable of executing the changed
code on the affected target. A historic deployment alone is insufficient.
The [selected application definitions](2026-12-08-permission-edge-review.md#selected-application-names-and-scheduled-future-execution)
take precedence over earlier generic execution names below. The actual
execution identity, target, and event checks remain required. The owner selected
the same short application names for SYSTEM and user execution, with initial
rights stated prominently for each route in the edge entity panel. Both
device-targeted cases end at SCCM_ClientDevice; the panel explains permitted
identity changes, session conditions and the accepted possible local escalation
where applicable. User-targeted user execution retains its AD User destination.
The same Deploy/HijackDeployed pattern is now selected for baselines, classic
packages and task sequences. Their
[six selected names and coverage boundaries](2026-12-08-permission-edge-review.md#selected-names-for-other-deployment-families)
take precedence over earlier generic names. Run Scripts uses the selected
SCCM_RunScript and non-traversable SCCM_RunScriptWithApproval names; only the
status-filter name remains pending. The current design does not claim to
encompass every SCCM execution method. The
[permission and identity comparisons](2026-12-08-permission-edge-review.md#permissions-and-execution-identity)
explain why an editable application's current User setting is not a permanent
limit on achievable execution rights.

The selected script relationships are
[SCCM_RunScript](../edges/SCCM_RunScript.md) and
[SCCM_RunScriptWithApproval](../edges/SCCM_RunScriptWithApproval.md).
The latter is non-traversable, with its precise eligibility still being clarified.
[SCCM_RunStatusFilter](../edges/SCCM_RunStatusFilter.md) remains a proposed name;
remaining exact route checks still need review. The owner requested that the
remaining unassessed
surfaces be tracked in a separate
[execution-coverage to-do](../../.tickets/research-assess-remaining-sccm-execution-surfaces-con-8d07.md).

Recent client-derived activity may support conditional user execution when the
other requirements pass, using activity within seven days of the collection
snapshot. User-targeted user-context execution ends at AD User; device-targeted
execution ends at SCCM_ClientDevice. The remaining schema, collection and route
details still need review before implementation.

SYSTEM execution against a managed client ends at `SCCM_ClientDevice`, using
`SCCM_SameHostAs` to reach AD where a verified match exists. An AD Computer is
not required merely to represent an SCCM client. The distinct site-server
status-filter route still identifies its actual server. The owner selected the
same SCCM_ClientDevice destination for device-targeted user-context execution,
retaining the possible local-escalation assumption. User-targeted user-context
execution continues to end at AD User.

Every decision below records its purpose and the alternatives considered. Some
alternatives can work with additional design or have reasonable tradeoffs; their
entries explain why they were not selected here rather than claiming they are
technically impossible. These are the alternatives considered in the recorded
discussion, not a claim that every possible graph design has been evaluated.

## Agreed documentation approach

The maintained rules are now in the required
[edge documentation standard](../../.agents/standards/edge-documentation.md).
Use that standard for each relationship's explanation, proposed and rejected
diagrams, Composition, remediation and evidence. Keep the worked examples and
SCCM-specific design decisions in this proposal.

Recording the standard does not mean every case below has already been rewritten.

## Worked example: SCCM_DeployApplication

**Status:** selected design; unimplemented. Final schema remains for review.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| `User` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |
| `Group` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |
| `Computer` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |
| `SCCM_AdminScope` | `SCCM_DeployApplication` | `SCCM_Collection` |
| `SCCM_AdminScope` | `SCCM_DeployApplication` | `SCCM_ClientDevice` |
| `SCCM_Collection` | `SCCM_HasMember` | `SCCM_ClientDevice` |
| `SCCM_ClientDevice` | `SCCM_SameHostAs` | `Computer` |

**Example**

- Alice is assigned the **Application Author** and **Application Deployment Manager** security roles, **Production Apps** security scope, and **Servers** device collection.
- Bob is assigned **Application Author**, the same scope and collection.
- Servers contains Client1 and Client2. No existing deployment lets Bob execute edited code.

**Rule:** Alice can supply her code and deploy it. Connect her through Servers only if she can arrange SYSTEM execution on both clients.

**Legend**

- Solid: traversable.
- Dotted: non-traversable.
- Green: highlighted attack path.
- Red: rejected connection, not created.
- Blue: assignment removable to break this route.

**Proposed paths**

```mermaid
flowchart LR
    A["Alice: User"] -->|"SCCM_HasEffectiveAccess"| R["Calculated access: SCCM_AdminScope"]
    R -->|"SCCM_DeployApplication"| S["Servers: SCCM_Collection"]
    S -->|"SCCM_HasMember"| C1["Client1: SCCM_ClientDevice"]
    S -->|"SCCM_HasMember"| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Composition and remediation**

Scope and collection labels describe each role assignment. They are not additional relationship kinds.

```mermaid
flowchart TB
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_DeployApplication"| Servers["Servers: SCCM_Collection"]
    Servers -->|"SCCM_HasMember"| C1["Client1: SCCM_ClientDevice"]
    Servers -->|"SCCM_HasMember"| C2["Client2: SCCM_ClientDevice"]
    C1 -->|"SCCM_SameHostAs"| AD1["Client1: Computer"]
    C2 -->|"SCCM_SameHostAs"| AD2["Client2: Computer"]
    Alice -->|"SCCM_IsMappedTo"| AA["Alice: SCCM_AdminUser"]
    Bob["Bob: User"] -->|"SCCM_IsMappedTo"| BA["Bob: SCCM_AdminUser"]
    AA -.->|"SCCM_IsAssigned<br/>Production Apps; Servers"| Author["Application Author: SCCM_SecurityRole<br/>Includes application Create and Modify"]
    AA -.->|"SCCM_IsAssigned<br/>Production Apps; Servers"| Deploy["Application Deployment Manager: SCCM_SecurityRole<br/>Includes collection Deploy Applications"]
    BA -.->|"SCCM_IsAssigned<br/>Production Apps; Servers"| Author
    AA -.->|"SCCM_IsAssigned"| Servers
    BA -.->|"SCCM_IsAssigned"| Servers
    linkStyle 0,1,2,3,4,5 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 8,9 stroke:#1565c0,color:#1565c0,stroke-width:3px
```

**Before drawing execution edges, verify**

- Alice's collected assignments grant the required permissions.
- Production Apps covers the application.
- Both clients can receive and run it as SYSTEM.
- Alice can set a usable deployment deadline.

These are supporting facts, not extra graph nodes or a new interface panel.

**Remediation:** remove either blue role assignment. Check for other grants or usable existing deployments before claiming access is removed.

**Evidence:** identities are illustrative. [Lab tests](../research/sccm-execution-permissions.md) demonstrated sufficient permissions; this exact built-in-role example and graph require validation.

### Rejected alternative: direct Windows-principal execution output

**Problem:** a direct Alice-to-client edge can represent the same verified
capability, but a second output layout adds options and documentation without
changing the permission checks. Use the AdminScope route consistently. Keep
the expected actor/action/target facts for validation instead of shipping a
direct-output mode. This alternative is valid in principle, not unsafe merely
because it is direct.

```mermaid
flowchart LR
    A["Alice: User"] -->|"SCCM_DeployApplication: rejected output"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: put Alice's combined permissions on Application Author

**Problem:** Alice can author and deploy because she has two roles. Bob has only Application Author. Using their shared author role as a traversable execution summary would let Bob follow Alice's deployment access. Keep the combined execution result attached to Alice.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -->|"SCCM_IsAssigned: rejected traversal"| R["Application Author: SCCM_SecurityRole"]
    A -.->|"SCCM_IsAssigned"| D["Application Deployment Manager: SCCM_SecurityRole"]
    B["Bob: SCCM_AdminUser"] -->|"SCCM_IsAssigned: rejected traversal"| R
    R -->|"Incorrect combined execution"| S["Servers: SCCM_Collection"]
    linkStyle 0,2,3 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: use a shared role as a traversable scope summary

**Problem:** in this variant Alice can deploy to Servers; Bob can deploy only to Workstations. Both hold Application Deployment Manager. Making role assignments traversable and placing Servers after the shared role lets Bob reach Servers. The role name does not carry each person's collection restrictions through a path.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -->|"SCCM_IsAssigned: Servers"| R["Application Deployment Manager: SCCM_SecurityRole"]
    B["Bob: SCCM_AdminUser"] -->|"SCCM_IsAssigned: Workstations"| R
    R -->|"Incorrect shared collection access"| S["Servers: SCCM_Collection"]
    R -->|"Incorrect shared collection access"| W["Workstations: SCCM_Collection"]
    linkStyle 0,1,2,3 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: equate deployment permission with arbitrary SYSTEM execution

**Problem:** Carol has only Application Deployment Manager. She can deploy existing applications, but that does not establish that she can choose their code. Without an independently verified way to supply code, do not give her this execution edge. A separately verified exploitable application could support another route.

```mermaid
flowchart LR
    C["Carol: User"] -->|"SCCM_IsMappedTo"| A["Carol: SCCM_AdminUser"]
    A -.->|"SCCM_IsAssigned"| R["Application Deployment Manager: SCCM_SecurityRole"]
    C -->|"SCCM_DeployApplication: unsupported"| T["Client1: SCCM_ClientDevice"]
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: check each role without combining Alice's permissions

**Problem:** Application Author supplies Alice's ability to write code; Application Deployment Manager supplies her deployment permission. Neither role alone proves this route. Rejecting both separately would miss Alice's actual ability to do both. Combine permissions held by the same person, retaining their scope and collection restrictions.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -.->|"SCCM_IsAssigned"| R1["Application Author: SCCM_SecurityRole"]
    A -.->|"SCCM_IsAssigned"| R2["Application Deployment Manager: SCCM_SecurityRole"]
    N["Missing result: Alice can supply AND deploy her code.<br/>Separate checks would miss her execution path.<br/>(annotation, not a graph node)"]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

### Rejected alternative: summarize access that covers only Client1

**Problem:** in this variant Alice has only Application Author. She can edit an application whose existing deployment has a scheduled future operation capable of running her code as SYSTEM on Client1, but not Client2. An execution edge to Servers would wrongly include Client2. Use Alice's AdminScope with SCCM_HijackDeployedApplication to Client1, without entering Servers.

```mermaid
flowchart LR
    A["Alice: User<br/>Application Author only"] -->|"SCCM_HasEffectiveAccess"| R["Calculated access: SCCM_AdminScope"]
    R -->|"SCCM_HijackDeployedApplication: too broad"| S["Servers: SCCM_Collection"]
    S -->|"SCCM_HasMember"| C1["Client1: usable future execution"]
    S -->|"SCCM_HasMember"| C2["Client2: no usable future execution"]
    R -->|"SCCM_HijackDeployedApplication: supported target"| C1
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
    linkStyle 0,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

### Technical notes for the worked example

- **Terminology:** Microsoft calls the built-in roles Application Author and
  Application Deployment Manager. The first creates/changes applications; the
  second deploys them. The assigned security scope limits application objects,
  while the assigned device collection limits the deployment targets.
  [Microsoft role and scope definitions](https://learn.microsoft.com/en-us/intune/configmgr/core/understand/fundamentals-of-role-based-administration).
- **Relationship names:** `SCCM_IsAssigned` connects `SCCM_AdminUser` to its
  `SCCM_SecurityRole` and `SCCM_Collection`. The role edge retains that role's
  collected scope and collection restrictions. See
  [assignment construction](../../src/openhound_sccm/transforms.py) and
  [kind definitions](../../src/openhound_sccm/kinds/edges.py).
  `MemberOf` is the actual AD membership kind, not an abbreviated SCCM role
  assignment. Do not rename an AD membership to `SCCM_IsAssigned`. Group
  inheritance remains required elsewhere in this design; this example uses
  direct SCCM administrative-user assignments to explain the distinction.
- **Composition:** role and collection assignment edges remain dotted and
  non-traversable. Blue changes only their display color, not their names,
  direction or traversability. Removing Alice's assignment in SCCM is the
  remediation; hiding or deleting a line from a displayed graph is not.
  Built-in role permissions cannot be edited individually. Removing/replacing a
  role assignment is one remediation; changes to a usable deployment or object
  access can also remove an independently supported route.
- **Supporting facts:** SYSTEM execution settings, content delivery and usable
  deadlines must be checked from collection evidence. They are described below
  Composition instead of drawn as an unexplained evidence-panel node. No new
  interface feature, application node or deployment node is proposed here.
- **Evidence limits:** the saved lab tested sufficient create/modify/deploy
  permission combinations using one restricted account and a one-device
  collection. It did not test this exact pair of built-in roles, these example
  identities or the proposed multi-client AdminScope graph. An Application Author can
  also execute through an editable existing deployment when its execution
  conditions pass; the main example explicitly excludes that independent route.
  Test the exact permissions and both client outcomes before treating this
  example as an implementation acceptance result.
- **Remediation limits:** removing Alice's author role does not necessarily
  erase an application or deployment she already created, and does not by itself
  prove an earlier compromise has been removed. The blue assignments identify
  ways to prevent this permission combination from arranging new execution.
  Reassess retained deployments, other assignments and already affected clients.

## Implementation readiness: remaining decisions and verification

This review records the owner's latest selections. Treat existing SCCM RBAC
relationships and collections as a fresh design, rather than keeping a separate
legacy policy. Verify implementation facts independently instead of asking the
owner to guess how SCCM or BloodHound works.

### Decisions and remaining choices

| Subject | Current decision or remaining choice |
|---|---|
| Permission output | Selected: AdminScope-only for calculated SCCM permission paths. Windows principals enter through SCCM_HasEffectiveAccess; actions originate at SCCM_AdminScope. No Direct/AdminScope mode option. Safely reuse complete collection coverage or reach only verified targets from AdminScope. Validate against independent expected capabilities and measure graph cost. |
| Role-named shortcuts | Selected: replace the seven role-named attack shortcuts with explicit execution/delegation actions. Preserve role names, paired assignments and remediation through supporting SCCM_IsAssigned evidence. SCCM_AllPermissions remains the distinct already-held administration action. |
| Application action names | Selected: SCCM_DeployApplication covers chosen code supplied through a new or changed application and a usable deployment the actor can arrange. SCCM_HijackDeployedApplication requires an existing deployment and an established scheduled future operation capable of running the changed code on the target. Earlier generic names are calculation categories, not the selected application output names. |
| Other deployment action names | Selected: SCCM_DeployBaseline, SCCM_HijackDeployedBaseline, SCCM_DeployPackage, SCCM_HijackDeployedPackage, SCCM_DeployTaskSequence and SCCM_HijackDeployedTaskSequence. Package means the classic package/program mechanism. Every HijackDeployed route requires an established scheduled future operation capable of running the changed code. Exact checks and permitted endpoints still need review. |
| Execution coverage | The four named deployment families cover the deployment objects in the saved studies, not every SCCM execution method. SCCM_RunScript is selected for complete client execution, with separate non-traversable SCCM_RunScriptWithApproval information. SCCM_RunStatusFilter remains a proposed name. Unassessed surfaces are tracked in con-8d07. These design decisions authorize no code or schema edits. |
| Approval-dependent script information | Selected: SCCM_RunScriptWithApproval is non-traversable and must not imply another approver cooperates. Its recommended eligibility is chosen-code control plus execution rights with another person's approval missing. Whether it also includes Run-only access to fixed prepared scripts remains under clarification. |
| Execution identity in application names | Selected: use the same short names for SYSTEM and user execution. Both device-targeted cases end at SCCM_ClientDevice; explain initial rights, permitted changes and applicable session/escalation conditions for each route in the edge entity panel. Keep each identity paired with its own conditions. User-targeted execution as a user retains its verified AD User destination. |
| Several applications support one action | Selected: emit one edge for the same source, destination and action kind, with a separate entity-panel explanation for each independently sufficient application route. Keep that route's evidence and remediation together. Removing one route leaves the surviving routes visible. Different action kinds remain distinct. Exact evidence storage and panel rendering still need verification. |
| Unrestricted administration output | Selected: SCCM_AdminScope -> SCCM_AllPermissions -> each verified affected SCCM_Site. Omit individual methods supported only by the summarized broad grant, retaining their checked evidence. Keep independently granted restricted routes that would survive its removal. A role name alone does not establish unrestricted authority. |
| Sharing criteria | Approved in principle only when every required role/individual-or-combined permission/object-scope/collection condition establishes the entire exposed capability for each actor. Preserve each actor's proof and material prerequisites. Exact grouping and evidence fields need the final graph specification. |
| Security scopes in AdminScope | Required calculation input wherever SCCM uses object scopes. Preserve the role that grants each action and its own scope/collection restrictions. AdminScope is the calculated result, not simply one role/collection/scope tuple. An informational SCCM_SecurityScope node is now recommended for review; the owner has not approved that new kind or its relationships. |
| Collection fan-out | Selected after clarification: reuse traversable HasMember for whole-collection summaries only when the complete capability applies to every reachable member and every traversable entry justifies that access. A separate execution-target relationship adds no permission-checking protection. Partial coverage bypasses the collection: AdminScope reaches only its verified targets. Final permitted member types and exact schema definitions still need review. |
| SYSTEM execution destination | Selected: SCCM_ClientDevice, then SameHostAs for AD correlation where established. Do not limit execution representation to AD-joined Windows computers. This does not by itself establish that a particular workload supports another client platform. |
| Device-targeted user execution destination | Selected: SCCM_ClientDevice, then SameHostAs where an AD match exists, retaining the possible local-escalation assumption. This replaces the earlier AD Computer endpoint. User-targeted execution still ends at AD User. |
| Required role change | The owner asked to encode a required role edit in an action-specific edge name. Represent that consequence from AdminScope, preserving the prerequisite separately from already-held capabilities. Earlier example for review: SCCM_ModifyRoleToExecuteAsSystemOnDemand. Exact combined-action names remain pending; preserve execution identity and event in each explanation consistently with the short application names. No additional kinds are approved by that illustration. |
| Conditional user paths and the possible-edges option | Selected: keep the path, including when --disable-possible-edges is selected, if the agreed recent-activity and other route conditions pass. Show its conditional nature and supporting evidence. Seven days is an eligibility rule, not a promise of another sign-in. |
| Existing user links and collection behavior | Design from scratch. Do not preserve older current-user/last-logon/primary-user attack shortcuts merely because they exist. Use one set of evidence and execution rules. A raw user association is supporting information, not by itself execution or credential control. |

The earlier built-in-role remediation goal remains: show which role assignment
can be removed, since individual built-in permissions cannot be edited. There
will be one capability calculation for built-in and custom roles, with output
appropriate to the selected layout. Existing shortcut behavior is not a second
permission engine to preserve. Role-specific names belong in the supporting
assignments and explanations, without parallel role-named attack edges.

### What AdminScope combines

AdminScope describes what one verified Windows principal can do after combining its SCCM
assignments. Its permission calculation uses:

| Input | Question it answers |
|---|---|
| `SCCM_SecurityRole` and its actual permissions | What actions can this person perform? |
| Assigned security scopes | Which applications, scripts and other supported objects do those actions apply to? |
| Assigned `SCCM_Collection` boundaries | Which users or devices can this person manage through those actions? |

For Alice, Application Author plus Production Apps can supply control of an
application. Application Deployment Manager plus the applicable object access
and Servers collection can supply deployment rights. Only after checking both
grants and the application's execution conditions can the result justify SYSTEM
execution against the qualifying clients. Emit that result through AdminScope;
there is one permission calculation and one selected output layout.

This is not one role plus one collection plus one scope joined into a node.
Multiple roles or group-inherited grants may contribute. Keep the boundary of
each granting action: broad Read must not widen narrowly scoped Modify. Existing
deployment routes can reach clients outside the editor's assigned collections;
their targets come from the usable deployment. Some SCCM object types do not
support security scopes, so do not invent a scope requirement for those actions.
Execution identity, delivery, approval, timing and any role-change prerequisite
still determine which attack relationships the calculated permissions support.

### SCCM_AdminScope, entered directly from the acting principal

**Selected:** use `SCCM_AdminScope`, described as a calculated administrative
scope. Microsoft calls the combined roles, security scopes and collections the
administrative scope of a user in
[role-based administration fundamentals](https://learn.microsoft.com/en-us/intune/configmgr/core/understand/fundamentals-of-role-based-administration).
The name replaces the earlier RSoP placeholder. Selecting the design name does
not register a kind or approve the final schema.

Explain that this is our calculated representation, not a separate SCCM object
retrieved from the provider. It may expose a verified portion of an actor's
administrative scope for safe sharing; it must not imply every such node is the
actor's complete set of permissions. Deployment, identity and timing checks
still govern its execution edges. Keep permissions obtainable only after a
role change separate from already held permissions, with the prerequisite
visible on the route.

The recommended AD traversable entry relationships remain below. Verified local
users/groups also need entry relationships, with their concrete node kinds still
to be selected as described in the local-principal requirement.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| `User` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |
| `Group` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |
| `Computer` | `SCCM_HasEffectiveAccess` | `SCCM_AdminScope` |

Start with the verified acting principal, not automatically `SCCM_AdminUser`.
For AD accounts, Alice may inherit
application-authoring rights through one AD group's SCCM administrator record
and deployment rights through another. Her combined administrative scope
belongs to Alice; neither group necessarily has that complete capability.
Alice may have no individual SCCM administrator record at all.

```mermaid
flowchart LR
    A["Alice: User"] -->|"SCCM_HasEffectiveAccess"| S["Calculated access: SCCM_AdminScope"]
    S -->|"SCCM_DeployApplication"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Rejected alternative: require an SCCM_AdminUser hop before AdminScope**

**Problem:** this can work for one verified record, but Alice may combine rights
from two group-backed SCCM administrator records and have no personal record.
A mandatory personal-record path would then omit her valid access or invent
a record SCCM never returned. Keep the direct principal-to-AdminScope entry;
retain the real contributing group records in Composition.

```mermaid
flowchart LR
    A["Alice: User<br/>No individual SCCM administrator record"] -->|"SCCM_IsMappedTo: unsupported"| F["Invented Alice record: SCCM_AdminUser"]
    F -->|"SCCM_HasEffectiveAccess: rejected entry"| S["Calculated access: SCCM_AdminScope"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Retain the real `SCCM_AdminUser` records, mappings and paired assignments in
Composition as evidence and remediation points. An independently sufficient
group can enter its calculated scope from the AD Group; members can use the
actual AD membership path. Combine separate grants on the individual actor
only when verified memberships establish that combination.

| Considered alternative | Reason for the recommendation |
|---|---|
| Retain SCCM_RSoP | Can work, but describes the calculation using an abbreviation rather than SCCM's documented administrative-scope concept. Use SCCM_AdminScope. |
| Rename to SCCM_SecurityScope | Incorrectly conflates effective administration with one input: the object security scope. Keep the proposed informational SCCM_SecurityScope kind distinct. |
| Start HasEffectiveAccess at SCCM_AdminUser | Works for verified authority represented by one record, including a verified local RBAC assignment. Combining several group records still requires another actor-specific result and entry point, or an invented personal SCCM record. Prefer the real acting principal consistently; keep the SCCM record as supporting evidence. |
| Put Alice's combined result on either contributing group record | Incorrectly gives its other members permissions inherited only through Alice's additional assignments. |
| Add both AD-actor and SCCM-record entry edges for the same authority | Adds duplicate paths and support work; the existing mapping and assignment evidence can explain the source without a second attack-path entry. |

### Local-principal requirement: Windows identities are not limited to AD

The owner requires principals local to the site server to be accounted for.
The earlier AD-only source wording is incomplete. The general rule is that
`SCCM_HasEffectiveAccess` starts with the verified principal that holds the
calculated authority. For a local account or group, retain its owning computer
and native SID; a failed AD lookup is not proof that the account is local or
that it has no SCCM access.

**Recommended design, concrete local kinds pending review:** local Windows
users/groups should be represented as real identities, distinct from their
`SCCM_AdminUser` assignment records. Extend collection to the actual hosting
computers relevant to the route: site server, SMS Provider and other implicated
site-system roles can be on different machines. This does not claim that SCCM
accepts every local account/group as an RBAC administrator. Verify acceptance,
effective assignments and authentication conditions for each supported route.

| Observed authority | What it may establish | What must not be inferred |
|---|---|---|
| Explicit SCCM role assignments held by a verified local identity | Its calculated SCCM administrative scope, when actual use and assignments are established | That every local account/group is an SCCM administrator, or that an AD lookup is required to represent a real local identity |
| Local administrator control of a site-system computer | A host-control route, followed by separately justified SCCM takeover paths | An existing Full Administrator role assignment for that local identity |
| Membership of the local SMS Admins group on an SMS Provider | WMI access to the provider, subject to actual connection conditions | Full SCCM administration or arbitrary execution without the relevant RBAC/content permissions |

Microsoft documents SMS Admins as a local group on each provider computer and
separately explains that RBAC determines which objects an administrative user
can view or manage. On a domain controller the group is domain-local rather than
host-local; resolve the actual principal instead of assuming the group type.
[Configuration Manager accounts and groups](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/accounts).

Keep these identity and permission checks explicit:

- Distinguish `PS1-PSS\operator` from `CAS-PSS\operator` and from
  `MAYYHEM\operator`. A shared username or password is not an identity match.
- Include the owning host in local identity keys. Built-in group SIDs such as
  the Administrators SID are reused across computers; SID alone would merge
  different local groups. Resolve local versus domain built-in identities from
  the observed host and directory context.
- Reuse the real AD identity when an AD user/group belongs to a local group;
  do not manufacture a second local copy of that domain principal.
- Combine grants through verified local and AD membership chains only where
  the relevant Windows/SCCM authorization actually uses them. Local group
  membership, provider connectivity and SCCM role assignments are different
  facts.
- Do not treat unresolved names or unknown local memberships as empty access.
  Preserve the returned SCCM record and explain the unresolved identity or
  incomplete route; withhold only the unsupported calculated relationship.

**Current implementation limit:** `SMS_Admin` collection retains AdminSid,
LogonName, AccountType and IsGroup, but there are no explicit local-user or
local-group kinds in the implemented SCCM node list. The current administrator
conversion routes SIDs into User/Group rows without an explicit verified local
identity model. Preserve these raw fields and investigate the classification
and host/membership evidence needed; do not label the existing behavior as
completed local-principal support.

**Alternatives:** dropping every principal that fails AD resolution loses real
local authority. Labeling all local identities as AD users/groups obscures
ownership and risks incorrect identity merging. Using `SCCM_AdminUser` as a
fallback attack-path start can represent a verified single-record RBAC route,
but creates different origin rules for equivalent AD/local authority and still
does not represent local membership or host-control authority by itself.

The BloodHound research below identifies native kinds and relationships to
reuse. Compatibility with the deployed versions, required collection sources
and read privileges still need focused validation. No schema, collector or
shared-library changes are authorized by this design note.

### BloodHound local-principal research

Reviewed December 7, 2026, using public BloodHound `main` and SharpHoundCommon
`v4` source. These are source observations, not a claim that the installed
BloodHound/SharpHound versions have been checked or that SCCM accepts every
local account as an administrative user.

**Native names:** the generated BloodHound schema defines `ADLocalGroup` and
`ADLocalUser`. Its Go variable names are LocalGroup/LocalUser; those are not
the serialized kind strings. `MemberOfLocalGroup` and `LocalToComputer` are
absent from `PathfindingRelationships`; `AdminTo` is present.
[Runtime kinds and pathfinding list](https://github.com/SpecterOps/BloodHound/blob/main/packages/go/graphschema/ad/ad.go).
The SharpHound labels agree with the AD-prefixed names.
[SharpHound labels](https://github.com/SpecterOps/SharpHoundCommon/blob/v4/src/CommonLib/Enums/Labels.cs).

**Collection:** SharpHound opens the remote SAM, enumerates available aliases
and reads their member SIDs. It obtains the machine SID to distinguish local
from domain principals, resolves domain members against AD, and handles domain
controllers separately. Local group IDs use the AD computer object SID plus
the local group's RID, so its Administrators group is identified as
`<AD computer SID>-544`, not the shared `S-1-5-32-544`. The routine enumerates
available aliases rather than only an English Administrators name; custom
groups such as SMS Admins may therefore be returned when the collection and
access succeed. It records failed reads. Crucially, the fresh local-principal
lookup branch explicitly skips local users, so this is not complete local-user
inventory.
[LocalGroupProcessor, including resolution and ID construction](https://github.com/SpecterOps/SharpHoundCommon/blob/v4/src/CommonLib/Processors/LocalGroupProcessor.cs).

**Import and calculation:** BloodHound imports group membership and the group's
owning computer as separate supporting relationships. Its later calculation
identifies Administrators groups by the `-544` suffix and creates `AdminTo`
relationships for qualifying members. Domain group membership can then carry
users to an independently sufficient group's AdminTo path.
[Local-group import](https://github.com/SpecterOps/BloodHound/blob/main/packages/go/ein/ad.go),
[local-group access calculation](https://github.com/SpecterOps/BloodHound/blob/main/packages/go/analysis/ad/local_groups.go).

This User example shows the native relationship kinds; Group and Computer can
also be observed as domain members. Dotted lines are non-traversable evidence;
the solid green AdminTo relationship is the calculated attack path.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| `User` | `MemberOfLocalGroup` | `ADLocalGroup` |
| `Group` | `MemberOfLocalGroup` | `ADLocalGroup` |
| `Computer` | `MemberOfLocalGroup` | `ADLocalGroup` |
| `ADLocalGroup` | `LocalToComputer` | `Computer` |
| `User` | `AdminTo` | `Computer` |
| `Group` | `AdminTo` | `Computer` |
| `Computer` | `AdminTo` | `Computer` |

```mermaid
flowchart LR
    A["Alice: User"] -.->|"MemberOfLocalGroup"| G["PS1-PSS Administrators: ADLocalGroup"]
    G -.->|"LocalToComputer"| H["PS1-PSS: Computer"]
    A -->|"AdminTo"| H
    linkStyle 2 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

#### Recommended application to SCCM

- Reuse native `ADLocalGroup` and, where supported and evidenced, `ADLocalUser`
  identities rather than inventing SCCM-specific copies. Preserve raw local
  SIDs and the owning host, but use BloodHound-compatible graph IDs so identical
  objects merge. Do not replace those IDs with a new host/SID hashing scheme.
- Reuse existing `AdminTo` host-control paths and add only the separately
  justified SCCM consequences. Local administrator membership does not create
  an observed SCCM Full Administrator assignment.
- Use collected local memberships when calculating SCCM authority. A traversable
  `ADLocalGroup -> SCCM_HasEffectiveAccess -> SCCM_AdminScope` alone will not
  give members a path through the native non-traversable MemberOfLocalGroup.
  Calculate entry edges for the actual qualifying principals, including an
  independently sufficient AD group, retaining local membership as proof.
  Do not change BloodHound's native membership relationship to traversable.
- A verified local account with usable SCCM role assignments may enter its
  calculated scope as that native local identity. Verify the account, host,
  assignment and authentication behavior before emitting this route. The
  existence of ADLocalUser in the schema does not prove SharpHound collected
  the account or that SCCM accepted it.
- Preserve the distinction between Administrators, SMS Admins and explicit RBAC
  assignments. Sharing a LocalToComputer relationship or being able to connect
  to WMI does not establish the same authority.
- Matching SharpHound's graph model does not give this collector access to an
  existing BloodHound database. Collect the membership evidence needed for
  offline calculations through verified local sources, or explicitly design a
  separate input. Importing both collectors' output later only merges graph
  identities; it cannot retroactively complete our permission calculation.

#### Limits and checks before implementation

- Check the deployed BloodHound version and its matching SharpHound release.
  The generated runtime schema currently uses ADLocalGroup/ADLocalUser, while
  `schemas/valid_edges.json` still contains LocalGroup names. Record this
  mismatch rather than treating that static list as the authority for current
  runtime labels.
  [Static relationship list](https://github.com/SpecterOps/BloodHound/blob/main/schemas/valid_edges.json),
  [collector compatibility guidance](https://github.com/SpecterOps/SharpHound).
- Compare sample SharpHound output and an imported graph with our proposed
  IDs/kinds. Confirm exactly one group per host, correct handling of renamed
  groups and domain controllers, and distinct same-name local accounts.
- Confirm native kind matching and new SCCM relationship support through the
  installed OpenGraph interface. Test that member-origin paths actually reach
  the calculated scope despite the native membership edges being non-traversable.
- Inspect real local-user coverage rather than assuming group collection includes
  all users. Separate collection failure from a successful empty membership.
  Prove supported local SCCM assignment and local-administrator takeover cases
  independently in the authorized lab before declaring either implemented.
- Reuse the graph contract; do not copy or add SharpHoundCommon code under this
  project's Apache-compatible dependency rule. SharpHoundCommon carries GPLv3.
  [SharpHoundCommon license](https://github.com/SpecterOps/SharpHoundCommon/blob/v4/LICENSE).

No implementation or schema changes were made for this research. The native
kind reuse and SCCM-specific entry relationships are recommendations for review.

### Proposal for review: informational SCCM_SecurityScope nodes

**Recommendation, not an approved schema change:** represent each collected
security scope as `SCCM_SecurityScope` in Composition. Production Apps would be a
named object users can inspect, rather than only an unexplained ID on an
assignment. Show its native ID and description when collected; identify it by
its hierarchy and native ID, not its display name. Keep scope restrictions paired
with their granting roles even when the scope also has its own node.

The benefit is explanation and remediation: users can identify a shared scope
and inspect the assignments that rely on it. Later collected object-to-scope
associations can explain why a particular application or script is usable.
These nodes do not themselves reduce attack-path edge counts or prove execution.
They add collection, schema, documentation, test and supporting-relationship work;
measure their cost in the selected AdminScope output.

| Alternative | Benefit and reason for the recommendation |
|---|---|
| Retain scope IDs/names only as assignment properties | Sufficient for a correct permission calculation and fewer supporting nodes/edges. Less convenient for inspecting one scope and its related assignments. This remains a valid simpler alternative. |
| Add informational scope nodes | Recommended for readable Composition and shared scope identity. Retain role-specific assignment evidence; separate links to a role and scope do not establish which pairing grants an action. |
| Make scope nodes traversable summaries | Rejected: sharing Production Apps does not mean two people hold the same actions. A reader could otherwise follow an editor's outgoing paths and acquire execution the reader cannot perform. Only a fully checked calculated capability may support the attack path. |

Important cases to preserve:

- An object can belong to multiple scopes; a usable grant through one applicable
  scope need not require every scope on that object. Evaluate each candidate
  grant without merging unrelated permissions or restrictions.
- The built-in All scope means access to all scopes; it is not an ordinary scope
  to which every object is assigned. Default does not mean all custom scopes.
- Scopes cannot nest. Do not create scope-inheritance paths.
- A scope node or an assigned scope ID alone does not show which objects belong
  to it. The relevant scope metadata and object associations still need verified
  collection sources, including incomplete-read handling.
- Identical scope IDs alone do not justify sharing AdminScope results. Different scope
  evidence does not automatically forbid sharing either: each actor must
  independently qualify for every exposed action, target and prerequisite, and
  retain its own supporting assignments.

Microsoft distinguishes roles, collections and scopes and documents the All,
Default, multiple-scope and non-nesting behavior in
[role-based administration fundamentals](https://learn.microsoft.com/en-us/intune/configmgr/core/understand/fundamentals-of-role-based-administration).
Native scope collection fields and required read privileges remain to be verified
before implementation. Exact supporting relationship kinds and endpoints also
need review. This proposal does not add a scope kind to the implemented schema,
make a scope relationship traversable, or approve application/deployment nodes.

### One AdminScope output and one permission calculation

First establish complete actor-specific capability records: applicable actions,
targets, Windows execution identity, event, paired assignment/scope proof and
any prerequisite action. Emit only the calculated administrative-scope layout:

```text
Whole-collection application capability with SYSTEM execution:
Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope
      -> SCCM_DeployApplication -> Servers -> Client1 / Client2

Partial application capability with scheduled future SYSTEM execution:
Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope
      -> SCCM_HijackDeployedApplication -> Client1
```

The collection route needs complete coverage of every reachable member.
AdminScope can instead reach individual verified targets without entering the
collection. Every principal entering a shared scope must qualify independently
for every outgoing action, target and prerequisite it exposes. Separate
permissions already held from role-change-dependent consequences.

Keep supporting role, scope, collection and deployment facts in Composition.
Built-in roles contribute to the same qualified action relationships as custom
roles. Preserve their names and actual assignments in the supporting evidence,
without role-named attack shortcuts or a second permission calculation.

### Why AdminScope-only output was selected

One output layout removes the public Direct/AdminScope mode choice, avoids
maintaining two graph presentations and makes permission paths consistent.
It does not remove the need to calculate complete authority or guarantee
fewer edges.

| Alternative | Benefit and reason it was not selected |
|---|---|
| Direct principal-to-target output only | Shorter isolated paths, but does not provide the selected calculated-scope representation and sharing. |
| Both selectable outputs | Useful for user-visible comparison, but adds options and representation checks without changing the permission calculation. Retain the correctness comparison internally instead. |
| One AdminScope per principal regardless of equivalent rights | Simple isolation, but can repeat every outgoing target edge. Share only independently verified equal capabilities where safe. |

For one principal and one client, direct output would need one execution
relationship; AdminScope needs two relationships and one calculated node.
For twenty principals with the same complete capability over one hundred
clients, the corresponding counts are 2,000 direct relationships versus 120
through one safely shared AdminScope. These are hypothetical counts excluding
common supporting facts, not measured performance.

Compare emitted reachability with an independent list of expected principal,
action, target, execution identity, event and prerequisites. Do not generate
that expectation by simply reading the same emitted graph. Measure total nodes,
edges, bytes, elapsed time and peak memory over representative fixed inputs.
A second shipped output mode is not required for those checks.

This choice applies to calculated SCCM permission attack paths. Native Windows
identity/host-control edges, informational SCCM assignments and role-edit facts,
and independently justified infrastructure, relay and database paths retain
their own meanings. Do not force them through an RBAC scope merely because their
source is a Windows principal. Final permitted kinds, properties and local
identity compatibility still need schema and route review.

### Facts and design artifacts to complete before implementation

- **Graph validation:** compare AdminScope paths, including collection summaries
  and verified subsets, with an independent expected-capability list over fixed
  cached and controlled inputs. Include supporting records and retained role
  labels. Check principal, action, target, identity, event and prerequisites.
  Interpret the approved AllPermissions site summary and its checked evidence
  when comparing capabilities; do not require a separate edge for every method
  supplied only by that broad grant. Verify that summary traversal cannot bypass
  user-execution conditions or widen site coverage.
  Measure actual graph size, runtime and memory during implementation.
- **Permission route table:** list application, package, task-sequence, script,
  configuration-baseline and site-status-filter routes, covering new deployments
  and existing-object modification. Specify operations, object scopes, collection
  coverage, content control, approval, Windows identity and usable triggers.
  Separate sufficient tested combinations from unproved minima; explicitly mark
  unsupported and unassessed cases.
- **Role-change calculation:** identify editable assigned roles, missing operations
  that can be added, whether successive permitted changes unlock further actions,
  and how the calculation stops. Recheck actual assignment boundaries at each
  step. Editing somebody else's role does not establish use of its assignments.
- **Collection and identity inputs:** verify complete operations and paired role
  assignments, device/user memberships, object scopes, deployments, schedules
  and AD identity matches. Establish the membership chains needed for split-group
  calculations without guessing nesting. Verify collection descendants and site
  ownership. An AD Group resource is not an individual user execution destination.
- **User activity and delivery inputs:** verify an available client-derived time,
  read privileges, refresh behavior, identity matching and field meaning. Existing
  `ADLastLogonTime`, current-user and primary-user fields do not automatically
  satisfy the new evidence rule. Prefer provider reads of reported client data;
  remote client WMI stays deferred. Establish usable execution events and delivery
  evidence. Individual-user targeting needs an actual supported mechanism, not
  an invented direct-user deployment API.
- **Specific evidence gaps:** verify unrestricted delegation using the actual
  All Systems and All Users and User Groups roots. The saved All Users test does
  not establish that precise case. Primary-device predeployment and device-specific
  approval are not proved by the saved experiments; establish positive controls
  and sufficient rights before including them, or retain them as unassessed.
- **Final graph specification:** provide one exact table of node kinds, stable
  IDs, edge names, directions, permitted starts/ends, traversability and evidence
  fields. Include role/scope provenance, per-actor proofs, conditional times,
  role-change steps and independent sufficient routes without mixing prerequisites.
  Verify that BloodHound supports the evidence format and inspectable links.
  The owner must review this concrete schema before schema edits.
- **Saved data and upload behavior:** define how incomplete or conflicting reads
  affect each route. Preserve independently supported routes, withhold unsupported
  ones and explain missing evidence. Recompute from saved facts using collection
  snapshot time. Verify that a later import removes withdrawn access and obsolete
  summaries; stable IDs alone do not prove old attack paths disappear.
- **Dependent surfaces and acceptance plan:** identify affected schema copies,
  README/help, architecture sections, queries, panels, fixtures, findings and
  privilege-zone rules. Preserve their classification intent. Specify positive
  and negative paths, Windows/WSL checks and cached-data comparisons before edits.
  Schedule lab writes around concurrent MSSQL/EPA work. This review authorizes
  no lab writes or shared-repository edits.

Ready to implement means the owner decisions have answers, input/route tables
identify supported and unassessed behavior without hidden fallbacks, the exact
graph specification is approved, and the owner explicitly authorizes coding.
Passing the finished collector's automated, live, import and finding checks is
completion work after implementation; those checks have not been performed by
this design review.

## Calculated action relationships: starts, ends, and meanings

For applications, use SCCM_DeployApplication and
SCCM_HijackDeployedApplication as defined in the
[current application table](2026-12-08-permission-edge-review.md#selected-application-names-and-scheduled-future-execution).
For baselines, classic packages and task sequences, use the
[six selected deployment names](2026-12-08-permission-edge-review.md#selected-names-for-other-deployment-families).
The earlier generic execution table below preserves the identity/timing cases
that must still be calculated. It is not a final registration table for those
names; resolve the status-filter naming and remaining script eligibility before
schema approval.
Computer remains the destination of the separate site-server route,
not a destination for application deployment.

A verified Windows principal enters the calculated result using
`SCCM_HasEffectiveAccess`. The action edges below then start at
`SCCM_AdminScope`, for built-in and custom grants alike.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| `SCCM_AdminScope` | `SCCM_ExecuteAsSystemOnDemand` | `SCCM_ClientDevice` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsSystemOnDemand` | `SCCM_Collection` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsSystemOnDemand` | `Computer` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnDemand` | `SCCM_ClientDevice` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnDemand` | `User` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnDemand` | `SCCM_Collection` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsSystemOnNextRun` | `SCCM_ClientDevice` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsSystemOnNextRun` | `SCCM_Collection` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnNextRun` | `SCCM_ClientDevice` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnNextRun` | `User` |
| `SCCM_AdminScope` | `SCCM_ExecuteAsUserOnNextRun` | `SCCM_Collection` |
| `SCCM_AdminScope` | `SCCM_AssignAllPermissions` | `SCCM_Site` |

These are execution categories and the selected delegation action; final
relationship names and schema definitions still need review.
The collection destinations above cover approved whole-device-collection
summaries. A user-targeted execution route must reach each independently
qualifying AD User; do not infer whole-user-collection coverage from membership.
Computer as an execution destination is reserved here for the distinct
site-server execution route.

The calculation retains SYSTEM versus user context and actor-arranged versus
usable existing-run distinctions. Delegation retains its separate
prerequisites. A native principal's `SCCM_ModifySecurityRole` relationship to
`SCCM_SecurityRole` remains informational and non-traversable; do not confuse
that supporting fact with a calculated execution edge.

Existing provider-computer and database `SCCM_AssignAllPermissions` paths have
independent infrastructure reasons and keep their separately justified sources.
They are outside this RBAC-source change.

## Built-in role evidence and calculated action relationships

Derive built-in and custom capabilities through the same complete calculation.
Use the explicit execution and delegation actions above. Preserve role names,
paired assignments and removal guidance in Composition through SCCM_IsAssigned.
The owner selected this approach in the
[role-named attack-path review](2026-12-08-permission-edge-review.md#role-named-attack-paths).

The seven former role-named attack outputs below are no longer selected. Their
role information remains relevant to the qualified action and its remediation:

| Former attack relationship | Supporting information retained |
|---|---|
| SCCM_FullAdministrator | Full Administrator assignment and its actual restrictions |
| SCCM_ApplicationAuthor | Author assignment and the usable executable object/deployment |
| SCCM_ApplicationAdministrator | Authoring/deployment assignments and applicable targets |
| SCCM_ComplianceSettingsManager | Configuration-item/baseline permissions and executable mechanism |
| SCCM_OSDManager | Task-sequence permissions, execution identity and usable event |
| SCCM_OperationsAdministrator | Applicable device-deployment or site-status-filter permissions |
| SCCM_SecurityAdministrator | Delegation or role-editing permissions and required steps |

An author still needs a usable existing execution mechanism for an
existing-deployment route. A security administrator may need to delegate before
execution. The action name and its supporting evidence must retain these
distinctions rather than allowing a parallel role-named shortcut to hide them.
The [review proposal](2026-12-08-permission-edge-review.md#role-named-attack-paths)
preserves the considered alternatives and their tradeoffs.

Administration already held remains distinct:

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AllPermissions | SCCM_Site |

The owner selected this site summary for verified unrestricted administrators.
Omit individual deployment, hijack and other method edges supported only by the
same unrestricted grant, retaining their explanations and checks as evidence.
Preserve independently granted restricted routes that would survive removal of
the broad grant. The Full Administrator role name alone is insufficient; verify
actual operations, object scopes and collection coverage. Built-in and custom
grants use the same calculation. The
[selected summary and boundary checks](2026-12-08-permission-edge-review.md#selected-site-summary-for-unrestricted-administrators)
record the rationale, alternatives, attack path and supporting Composition view.

The selected path is
`Windows principal -> SCCM_HasEffectiveAccess -> SCCM_AdminScope -> qualified action -> target`.
Keep SCCM administrator records, mappings and original paired assignments in
Composition. Do not retain old record-start, direct principal-target, or
role-named shortcut copies of that calculated permission path.

Removing or replacing a contributing built-in role assignment remains a useful
remediation because its individual permissions cannot be edited. Preserve each
actor's supporting assignments and assess alternative sufficient routes.

Infrastructure/provider/database paths, containment and identity-mapping facts
retain their separately established meanings. This is a design decision for
calculated RBAC access. The current collector and schema still emit the earlier
relationships; changing them requires implementation authorization and final
schema review.

## Why new and existing access paths start at the acting principal

The AD examples below explain why HasEffectiveAccess enters AdminScope from the actor. The
local-principal requirement above extends the same reasoning to verified local
Windows accounts/groups, with concrete local node kinds and routes still under
review. The concrete local identity types and their collection coverage still require
compatibility and route validation; do not discard real local authority.

An `SCCM_AdminUser` is SCCM's administrative record for an account or group. It
is useful evidence of roles and assignments, but it is not always the account
whose effective permissions establish a route. Alice might inherit application
authoring through one group and deployment authority through another without
having an individual SCCM administrator record.

Using verified principal starts consistently makes the graph identify the actor with the
capability. It avoids different starting-point rules for direct assignments,
group combinations and older built-in shortcuts. It also avoids inventing an
SCCM administrator record that the provider never returned.

Retain the existing SCCM administrator nodes, their assignment edges and
`SCCM_IsMappedTo` links. Each AdminScope entry and calculated action must identify which SCCM records
support it, so an operator can inspect the original assignments and remediate
the right source of access. These nodes are not removed or made redundant by
the calculated access path.

An unresolved account name is not permission to guess an AD or local identity.
Keep the SCCM evidence, investigate an evidenced host-local identity where
applicable, and explain any access calculation that cannot be completed.

| Considered alternative | Why it was not selected |
|---|---|
| Start all access at `SCCM_AdminUser`. | Works for a single SCCM record, but an actor combining group grants may have no individual SCCM record. Manufacturing one would misrepresent collected data. |
| Route only new permissions through AdminScope. | Leaves equivalent authority with different layouts. Built-in and custom grants use the same calculated actions and scope entry. |
| Keep both principal-start and SCCM-record-start copies of each permission path. | Adds parallel paths and repeated evidence without granting a distinct capability. Findings and queries would have to distinguish the duplicate representations. |
| Remove SCCM administrator records after moving access. | Loses a useful explanation of roles, original assignments and audit information. Access belongs on the actor; the granting record remains evidence. |
| Guess an AD identity from an unresolved or ambiguous name. | Can attribute authority to the wrong account. A useful-looking path is not sufficient justification for an unsupported identity. |

## Combining group permissions without inventing group powers

The [general graph design principles](2026-12-16-general-graph-design-principles.md)
record the broader rule for shared group paths, including technologies where a
personal deny can override a group grant and later imports can add membership
paths. SCCM's role-permission calculation must follow SCCM's own rules; do not
assume that a role permission set to No is an overriding deny. The group paths
below are subject to the general rule that every actor able to traverse the
shared path must qualify for its actions and targets.

Group permissions must combine only where collected membership chains establish
that the same identity inherits all required actions. Each action retains the
collections and object scopes of the assignment that grants it.

If a group independently has enough authority, start its access edge at the
group. Members can reach that edge through ordinary AD `MemberOf` paths; there
is no need to duplicate that complete path for every known member. Derive an
additional account-specific path where combining its different assignments
establishes an ability that no individual assignment establishes.

For example, Alice belongs to Application Authors and Deployment Operators.
The former supplies application creation/modification, and the latter supplies
deployment to Servers. Subject to compatible object access and all other route
conditions, Alice can receive an execution edge to a server. Neither group
receives that edge merely because Alice belongs to both. Bob, who belongs only
to Application Authors, must not inherit Alice's deployment authority.

Do not assume missing nested memberships. A group must never receive the union
of permissions held privately by its individual members.

| Considered alternative | Why it was not selected |
|---|---|
| Evaluate every SCCM administrator record independently. | Misses sufficient combinations held by one account through different group records. |
| Merge every role's collection and scope lists before checking actions. | Can borrow a broad Read boundary for a narrow deployment or modification action. Preserve the boundary of each granting action. |
| Give a group all powers held by any of its members. | Incorrectly gives Bob a capability that exists only because Alice has another assignment. |
| Copy every independently sufficient group path onto every member. | Can work for proven members, but creates unnecessary edges and still requires separate calculations for genuine cross-group combinations. Ordinary `MemberOf` paths already express the simple case. |
| Assume missing membership links. | Cannot establish that the same actor holds the complete permission combination. Missing membership is an evidence gap. |

## Why role membership stays informational

`SCCM_IsAssigned` remains non-traversable. It records an administrator's role or
collection assignment. An assignment to a role is different from permission to
modify that role.

A shared role node stores the actions its definition permits. Its members can
have different collection and object-scope boundaries. For example, Alice may
hold Application Administrator over Workstations while Bob holds that same role
over Servers. A shared traversable role-to-device path could let Alice follow
Bob's access to Servers. Ordinary pathfinding does not enforce the properties
on Alice's incoming assignment edge as conditions on later edges.

### Why HasSecurityRole alone cannot summarize scoped SCCM access

`HasSecurityRole` is the descriptive name used in this discussion; the existing
collector records role assignment with `SCCM_IsAssigned`. No new relationship
name is approved by this example. Consider two assignments of the same role:

```text
Alice -> HasSecurityRole -> Application Administrator
Bob   -> HasSecurityRole -> Application Administrator

Alice's assignment: Workstations collection and Desktop Apps object scope
Bob's assignment:   Servers collection and Server Apps object scope
```

If the shared role has traversable paths to both populations, Alice can follow:

```text
Alice -> HasSecurityRole -> Application Administrator
      -> Servers collection -> Server1
```

That path has borrowed Bob's assignment boundary. Summarizing at the collection
after the role does not fix the problem: both actors already reach the same
role, and both can follow all its traversable outgoing paths. Keeping Alice's
collection IDs as properties on her incoming edge preserves the evidence but
does not make ordinary traversal filter the later choices.

The same role name or built-in role ID therefore does not establish the same
usable access. Identical collections alone are also insufficient when object
security scopes or execution prerequisites differ. A role holding only one
part of a required permission combination must not expose the complete action
just because one holder obtains the other part through another assignment.

Traversable role membership is not inherently impossible. It can safely expose
capabilities guaranteed to every actor reaching that role node, with the same
applicable targets and conditions. All holders sharing the complete result is
one sufficient case. A verified common subset is another, provided additional
personal access remains separate. Audit every other traversable route into the
node as well: permission to edit a role definition is not itself permission to
use its holders' assignments. The agreed `SCCM_ModifySecurityRole` relationship
remains non-traversable.

For general SCCM assignments, the accepted design keeps raw role membership
informational and evaluates scoped calculated-access nodes or safe collection
summaries instead. A conceptual scoped alternative is:

```text
Alice -> [Application Administrator capability over Workstations]
      -> Workstations collection -> Workstation1

Bob -> [Application Administrator capability over Servers]
    -> Servers collection -> Server1
```

Those calculated capabilities can be shared with other actors who independently
qualify. The native role definition remains supporting evidence. A calculated
node for each role-and-collection pair is not automatically sufficient: include
relevant object scopes, conditions and complete permission combinations when
deciding what may safely be shared. Exact node names and sharing rules remain
under review; these examples authorize no schema change.

| Alternative | Benefit | Decision after the teammate-model review |
|---|---|---|
| Traverse through a shared role | Fewer repeated access edges and a visible role within a path. | Valid only for capabilities guaranteed to every actor reaching it. General SCCM role membership does not establish matching collection/object boundaries or a complete attack capability, so raw assignments remain informational. |
| Add a node for every assignment | Can represent each member's boundaries separately. | Valid evidence layout, but adds no edge savings by itself and cannot alone express an action requiring several assignments. A complete route still needs calculation for one actor. |
| Calculate the identity's access to the actual target | Keeps the required actions, actor and target together. | Correctness and edge-count comparison baseline. Shared calculated access or uniform target sets are now candidates for reducing repetition, subject to the checks below. |

This follows the [approved assignment design](../changes/2026-10-26-role-assignments.md).
Making built-in administrator-to-device role paths traversable, as recorded in
the [earlier traversal decision](../role-account-traversability.md), did not make
membership in the shared role traversable. AD `MemberOf` remains a different
relationship with its existing meaning.

## Shared calculated access: selected AdminScope layout

The owner accepted separating two tasks: establish what one actor can do, then
summarize reusable results. We do not need to reproduce every SCCM permission
as a graph relationship. Calculate the operations relevant to each supported
attack capability and retain the assignments that explain the result.

### Several independent routes behind one action edge

When several applications independently establish the same action from the same
AdminScope to the same target, emit one edge and explain each application route
separately in the edge entity panel. Keep its granting assignments, executable
component, execution rights, targets, scheduled operation and other required
conditions together. Different action kinds remain distinct. If one route loses
its supporting evidence, retain the others without borrowing the removed
route's facts. The
[selected rule and Payroll/Inventory example](2026-12-08-permission-edge-review.md#selected-edge-and-explanation-rule)
record the decision and the remaining evidence-format and display questions.

### Combining assignments needs a complete-capability calculation

The teammate's scoped-assignment pattern preserves principal, role and boundary.
Its effective-access pattern, called RSoP in the teammate's proposal, can represent a
combined result. Although the proposal introduces that pattern mainly for Deny
rules, SCCM also needs the calculation when a capability requires several
assignments. Ordinary traversal to two assignment nodes does not require an
attacker to possess both before continuing.

For example, Application Authors supplies content control, Server Deployers
supplies deployment authority, and Alice belongs to both. After checking the
boundaries and other execution conditions, a conceptual traversable path is:

```text
Alice -> Has effective access -> [SYSTEM execution on Servers]
      -> Execute as SYSTEM -> Server1
```

These labels illustrate the layout; they are not approved kind names. Retain
non-traversable supporting links to both contributing assignments. Bob, who is
only an Application Authors member, must not reach the combined capability.
Neither contributing group receives that capability solely because Alice has
both memberships. A group that independently supplies the complete capability
can be its origin. Several actors can share a calculated result only where
each has every capability and condition exposed by that shared result.

It is also valid to share a common guaranteed subset while keeping additional
personal capabilities separate. Do not describe that subset as the actor's
entire effective access. Keep actual available permissions distinct from
obtainable capabilities that require editing an assigned custom role first.

### Edge savings come from reuse, not an extra node

For illustration, suppose 20 separate AD groups independently have the same
one execution capability over 10,000 devices, without an existing AD group
already representing their common access:

| Layout | Relevant traversable edges |
|---|---:|
| Each group directly reaches every device | 200,000 |
| One assignment node per group, each reaching every device | 200,020 |
| All groups reach one shared calculated capability, which reaches the devices | 10,020 |
| All groups reach one safe target-set node, which reaches the devices | 10,020 |

These are hypothetical counts, excluding supporting evidence links and existing
AD membership. The shared layouts save about 95 percent in this example. If only
one group has the capability, an intermediate node alone provides no savings.
First account for reuse already available through AD groups; do not claim a
saving by comparing against unnecessary copies on every member account.

Use shared complete capabilities and uniform target sets where safe within
AdminScope-only output. Validate actor-to-target capabilities against independent
expected results over the same representative inputs. Record total node and
edge counts, including evidence links, and calculation time and memory where
measurable. A hypothetical reduction is not a measured SCCM result.

A collection identifies device or user membership. An object security scope
identifies access to supported objects such as applications. Preserve both
boundaries separately. An existing collection can support a summarized execution
route only when the particular incoming capability really applies to every
reachable destination under the stated conditions. Collection read or membership
editing must not inherit deployment powers. Keep SYSTEM and user-context routes,
and actor-arranged and existing-event routes, distinguishable.

### When a device collection can summarize a traversable path

Collection summarization is a valid candidate, not a rejected design. A
conceptual path is:

```text
Alice -> [Complete execution capability] -> Servers collection
      -> [Has member] -> Server1
```

The incoming edge must mean that Alice has the complete execution capability
over the reachable devices, not merely a collection assignment, Read, or a
deployment operation without content control. Calculate any required combination
of Alice's assignments first. Ordinary assignment and inspection relationships
remain non-traversable. Bob's non-traversable Read relationship to the same
collection does not allow him to follow its outgoing attack paths.

Three checks determine whether this summary is safe:

1. The capability must apply to every device reachable through the collection's
   traversable outgoing paths, under the agreed potential-path assumptions. A
   usable existing deployment to Server1 alone does not establish next-run
   execution on Server2 merely because both belong to Servers. A complete route
   that lets Alice create a suitable deployment for the whole collection may
   instead justify the summary. Uniform potential capability does not require
   every computer to be online or execution to have already occurred.
2. Every traversable way into the collection must justify its shared outgoing
   paths. Audit existing and proposed incoming paths, not just the new execution
   edge. An operation that only changes collection membership must not become a
   way to execute code on all members. Non-traversable evidence edges do not
   create this problem.
3. Preserve the execution identity, event and prerequisites. Different incoming
   execution edges may retain their distinct meanings on the path, but ordinary
   traversal cannot select different outgoing member subsets based on the
   incoming edge or its properties. If one actor's route covers only Server1 and
   another's covers both servers, the same shared collection fan-out cannot
   safely represent both capabilities.

When these checks pass, collection summarization can avoid repeated
scope-to-device action edges. When they fail, let the actor's AdminScope reach
only the verified subset. Choosing collection coverage or individual targets is
an internal representation decision within the single AdminScope layout.

Current `SCCM_HasMember` relationships are absent from the collector's traversable
kind list in [`kinds/edges.py`](../../src/openhound_sccm/kinds/edges.py). They do not
already provide the proposed traversable fan-out. This is a description of the
current implementation, not a fresh-design constraint. Choose membership and
execution relationship names and endpoints deliberately, review every reachable
path, and update schema and documentation together after approval. This note
changes none of those runtime relationships.

### Collection exceptions and concrete failure examples

Suppose Servers contains Client1 and Client2. Alice can edit an application
already deployed to Client1, with a scheduled future operation capable of
executing the changed code as SYSTEM. She cannot
deploy it to Client2. The exception path is:

```text
Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope
      -> SCCM_HijackDeployedApplication -> Client1
```

There is no path from Alice to Client2. Sending Alice through the whole Servers
collection would invent that capability. If Bob independently has complete
rights to author and deploy to both clients, Bob may have a whole-collection
summary. Alice must not reuse Bob's broader calculated result.

Other failure cases, expressed without relying on old graph behavior:

- **Changing a list is not controlling everything on the list.** A contractor
  can add or remove device collection members but cannot choose executable code
  or arrange its deployment. A traversable contractor-to-collection editing
  relationship followed by execution membership would incorrectly give control
  of every listed client. Keep that partial right informational unless a
  separately established complete attack route makes it useful.
- **Running fixed instructions is not choosing new instructions.** Helpdesk can
  run an approved inventory script but cannot change its content or satisfy the
  requirements to run a new script. Traversing through that permission to all
  devices must not imply arbitrary chosen-code execution.
- **A user list is not proof of a usable client.** Bob and Carol belong to a user
  collection. Bob has qualifying recent client activity; Carol has none. A
  deployment capability pointing to the whole collection and then to both AD
  users would invent the agreed conditional execution route to Carol.
- **The same collection does not supply the same object rights.** Alice can
  deploy to Servers but cannot modify an eligible application or create chosen
  content. Bob can supply content. Alice must not borrow Bob's missing action
  through the shared collection or a shared application node.

Reusing ordinary membership can be safe if every traversable incoming route
establishes full capability and every reachable member qualifies. A dedicated
execution-membership relationship helps separate facts from capabilities, but
is not a substitute for those checks: Alice's narrower route would still be
wrong if it reached the same collection's full execution fan-out.

### Mermaid counterparts for the collection exception

Alice can change code that will run again on Client1, not Client2. These diagrams
show the correct destination and why whole-collection summarization would fail.

Correct: Alice's calculated access reaches only the affected client.

```mermaid
flowchart LR
    Alice["Alice: AD User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_HijackDeployedApplication"| Client1["Client1: SCCM_ClientDevice"]
```

Rejected: going through all of Servers would incorrectly give Alice a path to
Client2. The red path shows the unsupported consequence, not an emitted path.

```mermaid
flowchart LR
    Alice["Alice: AD User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"Incorrect whole-collection grant"| Servers["Servers: SCCM_Collection"]
    Servers -->|"SCCM_HasMember"| Client1["Client1: SCCM_ClientDevice"]
    Servers -->|"SCCM_HasMember: incorrect access"| Client2["Client2: SCCM_ClientDevice"]
    linkStyle 3 stroke:#c62828,stroke-width:3px
```

More elaborate sharing between partially overlapping capability sets is a later
optimization, after the simpler layouts are correct and measured. The final
choice must preserve the same valid actor-to-target paths, including allowed
role-change sequences and explained conditional user execution. It must not
borrow another actor's permissions or remove valid combinations. Raw role
membership remains informational; this agreement does not make it traversable.

### Recent client activity can support conditional user execution

The owner accepted recent device-derived user activity as evidence for a
potential user-execution path, provided the other deployment and execution
conditions pass. User collection membership alone is insufficient. A recent
activity record supplies a credible known client, not proof that the user will
sign in again or that this deployment has arrived.

For each such route, preserve the matched AD user, identified SCCM client,
activity time, inventory or observation time, source field and required future
event. Verify the meaning and availability of the field before implementation.
Microsoft's `SMS_SystemConsoleUser.LastConsoleUse` records console logoff time,
not a live-session check, and depends on logon/logoff auditing. A missing record
does not prove the user never uses a managed client.

Required deployment, applicable execution settings, control of chosen code and
a usable installation or reexecution event still need checking. An Available
deployment that depends on another person's future Install action is not an
automatic execution route. An old successful installation is not proof that
modified code will run again. Stronger client policy/state evidence should be
retained where available, without assuming the collector can access endpoints.
This agreement does not expand collection into deferred remote client WMI work.

The owner selected activity within seven days as the limit for this conditional
route. Compare the actual activity timestamp with the collection snapshot time:
an age of exactly seven days qualifies, while an older record does not. A recent
inventory read does not make an old activity record recent. Preserve both times;
missing or unusable activity timestamps cannot establish this route. This is our
chosen graph-evidence rule, not an SCCM requirement or a guarantee of another
sign-in. Stronger independently established execution routes remain separate.

For user-context execution targeting a user collection or an individual user,
the owner selected the recipient's AD `User` as the graph destination. Retain
the evidenced client and conditions; the path does not prove password possession
or unrestricted impersonation from code execution as that user on one computer.
Verify the actual targeting mechanism before implementing an individual-user
route; this decision does not establish a new SCCM API or method.

### User-context destinations depend on how the deployment is targeted

Apply this distinction to both user-context execution names, retaining the
OnDemand versus OnNextRun event checks:

| Deployment targeting | Initial execution context | Traversable destination | Required explanation |
|---|---|---|---|
| User collection or an individual user | The targeted user | That user's verified AD `User` | Identify the supporting client and delivery/execution conditions. Apply the seven-day activity rule when relying on the conditional recent-activity route. |
| Device collection, with the setting to execute as the logged-in user selected | The logged-in user on each affected device | `SCCM_ClientDevice`, then `SCCM_SameHostAs` where an AD match exists | Execution initially has the logged-in user's rights. The owner accepts possible local privilege escalation as the reason this is a traversable device-control path. |

For example, these are two distinct potential paths:

```text
Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope
      -> SCCM_ExecuteAsUserOnDemand -> Bob (AD User)
  Evidence: user-targeted deployment, Bob's supported client and recent activity,
  chosen-code control, and a usable execution event.

Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope
      -> SCCM_ExecuteAsUserOnDemand -> Server1 (SCCM_ClientDevice)
      -> SCCM_SameHostAs -> Server1 (AD Computer, where matched)
  Evidence: device-collection targeting, user-context execution setting,
  chosen-code control, a usable execution event and assumed local escalation.
```

The second route does not need a known recipient AD User merely to identify its
destination: collection membership identifies the device. It still needs usable
logon and execution conditions. Permission to deploy a fixed application alone
does not prove chosen-code execution, and the setting alone does not prove that
an execution event will occur. The seven-day user-activity rule supplies evidence
for the conditional user-targeted route; it is not a new requirement to identify
every logged-in user for a device-targeted computer path.

Do not add a parallel direct computer-control edge solely because a deployment
targets a user. Conversely, do not substitute an inferred last user for the
device destination of a device-targeted deployment. The owner selected these
different endpoints to show the targeted AD user or SCCM client, respectively.
Do not guess an unresolved AD identity. A missing AD user match prevents that
user-targeted edge; a missing AD computer match prevents SameHostAs, but does
not suppress an otherwise supported execution edge to SCCM_ClientDevice.

The final destination split replaces both earlier blanket-client destinations
and the interim AD Computer endpoint for device-targeted user execution. It
retains traversability and the explicit local
escalation assumption on device-targeted routes. Calling them SYSTEM execution
would hide their actual initial rights; withholding their computer paths until
a particular local escalation is proved would contradict the accepted potential
path convention. User-targeted SYSTEM execution remains a SYSTEM route to the
identified SCCM client through the SYSTEM destination design; a user
collection does not turn SYSTEM execution into execution as that user.

These are approved destination semantics, not implemented schema changes.
Final kind definitions, supporting properties and the shared-access layout still
need review before implementation.

## Why the execution calculation needs an identified destination

Keep applications, packages, scripts, deployments and execution conditions as
supporting evidence rather than adding those object types as graph nodes in
this change. A calculated execution route is emitted only after checking
that one acting identity has the required combination for that actual destination.
It can therefore express a complete route without letting pathfinding join unrelated
actors' partial permissions.

| Considered alternative | Why it was not selected |
|---|---|
| Add application, package and deployment nodes to every path. | Could work with a suitable design, but adds node types and longer paths. Ordinary traversal through those objects does not itself enforce all required permissions for the same actor. |
| Let partial collection rights reach a shared traversable execution fan-out. | Unsafe if those incoming paths are traversable: they would inherit missing authoring/deployment powers. A complete-capability edge into a collection can work after the collection-summary checks above; non-traversable Read or assignment links do not create this problem. |
| Restrict every existing-object route to the editor's assigned device collections. | Misses the demonstrated case where editing an object affects a device through its existing deployment, despite the editor having an empty assigned collection. |
| Leave existing-deployment routes outside this effort. | Leaves demonstrated custom-role exposure unrepresented. The owner included the additional collection and analysis needed for these paths. |

## Documentation for the four execution edges

The following sections retain the checks associated with the earlier four
generic names. The selected deployment names now use Deploy and HijackDeployed
for applications, baselines, classic packages and task sequences, with a
scheduled future operation required for every hijack route. Use the
[current application definitions](2026-12-08-permission-edge-review.md#selected-application-names-and-scheduled-future-execution)
and [other selected deployment names](2026-12-08-permission-edge-review.md#selected-names-for-other-deployment-families)
when finalizing examples and schema. Run Scripts has the selected SCCM_RunScript
and non-traversable SCCM_RunScriptWithApproval names; the status-filter name is
still pending. The earlier names do not authorize
parallel generic deployment edges. The
[coverage review](2026-12-08-permission-edge-review.md#coverage-of-deployment-and-other-execution-methods)
distinguishes the tested methods from broader surfaces needing investigation.

Each action below starts at SCCM_AdminScope. The acting Windows principal
enters that scope through SCCM_HasEffectiveAccess; statements about supplying,
modifying or executing code describe that principal's verified authority.

### `SCCM_ExecuteAsSystemOnDemand`

The source can supply chosen executable code and arrange an execution event on
the destination as SYSTEM. A working combination may include authoring an
application, package, task sequence or configuration item and possessing the
matching deployment action on the target collection. A site status-filter route
instead targets the site server's `Computer`, without requiring an SCCM client.

OnDemand describes the source's ability to arrange the event, including a new
deadline. It does not promise immediate execution: policy delivery, deadlines,
client availability and applicable execution conditions still matter.

The edge must explain the particular object type, authoring actions, deployment
or site action, relevant scopes/collections, and any role-modification step.

Requiring a suitable deployment to exist already would miss the source's
ability to create one. Treating deployment permission alone as arbitrary code
execution would make the opposite mistake: it does not establish control over
the executable content. Requiring an SCCM client on a site server would also
miss the separate status-filter route. That route ends at the actual site-server
computer, without implying that every server in the hierarchy runs the command.

### `SCCM_ExecuteAsUserOnDemand`

The source can supply chosen executable code and arrange its execution in a
user's Windows context on the identified client. Preserve the user identity
where established and explain session, policy and installation conditions.
For user-targeted deployments, end the path at the recipient's verified AD
`User`, retaining the supporting client as evidence. For device-collection
deployments set to execute as the logged-in user, end it at `SCCM_ClientDevice`
and explicitly assume local escalation is possible, as described above. Use
`SCCM_SameHostAs` for AD correlation only where the match is verified.
The ability to deploy a fixed application or run a fixed approved script alone
does not establish the ability to choose arbitrary code.

This is a traversable potential attack path under the agreed CanRDP-style
convention. It does not establish SYSTEM execution. Any onward action requiring
administrator rights assumes another local escalation unless the collected
evidence independently establishes sufficient rights. Naming the identity and
explaining this assumption does not make BloodHound enforce it during traversal.

Calling this SYSTEM execution would conceal an additional escalation assumption.
Excluding it from pathfinding would omit a useful potential route under the
owner's chosen CanRDP-style convention. The selected design keeps it traversable
and names the actual initial execution identity.

### `SCCM_ExecuteAsSystemOnNextRun`

The source can modify executable content and an established future execution
mechanism can run that content as SYSTEM on the identified client. Examples in
the saved research include editable application detection and recurring
configuration-baseline evaluation. Package and task-sequence paths need a
usable execution event such as a supported repeating schedule; a completed
one-time deployment alone is insufficient.

The source need not have permission to create the existing deployment. Object
modification is checked against that object's scopes, then its existing
deployment and execution mechanism identify the affected devices. Do not
restrict this route to the editor's assigned device collections: the lab
demonstrated an editor assigned an empty collection affecting a device through
an existing deployment.

OnNextRun distinguishes reliance on the existing mechanism from authority to
arrange another event. Preserve any notification or other action actually
required by the supported route; do not turn a tested accelerated sequence into
an untested passive guarantee.

Treating every historical deployment as a future execution event would create
paths for completed one-time work that does not run again. Treating an accepted
notification request as proof of execution has the same problem. The saved
experiments required independent execution markers; the collector's proposed
edge instead needs a supported, usable future mechanism and must describe it.

### `SCCM_ExecuteAsUserOnNextRun`

The source can modify executable content that an established future mechanism
can run in a user's Windows context on the identified client. Apply the same
object, deployment and trigger checks as the SYSTEM counterpart and the same
destination split and escalation explanation as the user OnDemand counterpart.

Neither the user's collection membership, a historical logon nor a primary-device
association alone proves delivery or execution on that computer. Recent
client-derived activity may support the conditional potential route described
above, subject to the agreed freshness limit and all other execution checks.
An Available deployment requiring somebody else's future Install action does not by itself
establish an automatic next execution. If the destination or required mechanism
is unassessed, explain the missing evidence instead of emitting a definite
device path.

For both identity categories, assess the context the source can arrange. The
saved application experiments showed that Application Modify can change User
execution to System. A mutable current User setting must not be treated as an
unchangeable privilege ceiling. Other workload types need their own checks.

Treating every primary-device association or last-logon record as a delivery
guarantee could select a computer that never receives this deployment. Selecting
the first associated computer would also discard other possible destinations.
Keep the actual supported recipient/device evidence instead. Freezing the
current User setting as a permanent maximum would miss the demonstrated ability
to change application execution context; assuming all object types support that
same change would extend the evidence beyond the tested application behavior.

### Why retain separate names when all four are traversable?

SYSTEM and user execution establish different initial rights. OnDemand and
OnNextRun require different actions and can lead to different remediation.
Separate names let an operator understand a path before inspecting all its
properties. A single generic execution edge would hide both distinctions.

The owner's choice allows user-context execution in potential attack paths,
consistent with [CanRDP](https://bloodhound.specterops.io/resources/edges/can-rdp),
which is traversable while expressly not guaranteeing privileged execution.
The four-way split retains that usefulness while exposing the actual access
and trigger. Traversability must never be reported as proof that execution,
local escalation or credential recovery has already occurred.

| Considered alternative | Why it was not selected |
|---|---|
| One generic `SCCM_Execute` edge. | Hides both the initial Windows rights and whether the actor can arrange execution or must await an existing mechanism. |
| Separate only SYSTEM from user execution. | Still hides the different trigger requirements and remediation for OnDemand and OnNextRun. |
| Separate only OnDemand from OnNextRun. | Makes ordinary-user execution look equivalent to SYSTEM unless every viewer inspects additional properties. |
| Put all distinctions only in properties. | Could retain the data, but the owner chose names that communicate access level and trigger directly in paths and edge-kind selections. |
| Make only SYSTEM execution traversable. | Excludes the potential user-execution paths the owner chose to include under the CanRDP-style convention. |
| Describe every traversable execution edge as proven full computer control. | Conceals the local escalation assumption on user-context paths and confuses a potential capability with an observed successful compromise. |

## `SCCM_AssignAllPermissions`: administrative delegation

The new permission-based variant means the source can grant unrestricted SCCM
administration. Verify the sufficient administrative operation and that the
granting assignment itself covers the necessary global collections and object
scopes. Broad Read from another role does not widen a narrow granting action.
Restricted Full Administrator delegation must not become a hierarchy-wide edge.

Administrative Users Add and Modify are distinct routes. Modify can change an
existing administrator entry when permitted. Add can create another SCCM
administrator entry for an existing AD identity; it does not create that AD
identity or replace the caller's existing SCCM entry.

The owner agreed to include Add-only authority as traversable when its granting
boundaries are unrestricted. Explain that exploiting it may require another AD
account or group under the attacker's control. The collector does not have to
prove possession of that second identity, but must not claim it created one or
recovered its credentials.

Record which operation establishes the path, which assignments and boundaries
support it, and whether changing a custom role is a prerequisite. The existing
`SCCM_AllPermissions` shortcut describes already-held administration rather than
this authority to grant it. Existing database/provider variants retain their own
explanations and must not receive the ordinary-delegation prerequisite text.

| Considered alternative | Why it was not selected |
|---|---|
| Use `SCCM_AllPermissions` for the ability to grant permissions. | Conflates currently held unrestricted authority with an action that can grant it and may require another principal. |
| Create a second delegation kind for ordinary SCCM administrator sources. | Duplicates the existing `SCCM_AssignAllPermissions` meaning. Source-specific explanations can distinguish ordinary delegation from provider/database control. |
| Exclude Add-only authority until another controlled AD identity is proved. | Hides a useful potential delegation path. The owner chose to expose it with that prerequisite explained. |
| Treat Add as permission to replace the caller's existing SCCM entry. | Contradicts the saved Add/Modify comparison. Add creates another entry; Modify changes an existing permitted entry. |
| Treat a narrow grant, or broad Read from another role, as unrestricted delegation. | Discards the granting action's tested collection and scope limits. A powerful role name does not remove those limits. |

## `SCCM_ModifySecurityRole`: control of a custom role definition

The source can edit the destination custom role's allowed operations. This can
add permissions the editor does not already have; it is not merely authority
to redistribute current rights. It can also affect other holders of that role.
Built-in role definitions cannot be modified.

The [saved permission experiment](../research/sccm-execution-permissions.md)
started an account with only Security Roles Modify, assigned through a custom
role over an empty device collection and Default object scope. Using that
restricted account, the experiment changed its own role to Site Read plus
Manage Status Filters, reconnected, and obtained SYSTEM execution on PS1-PSS.
That demonstrates escalation beyond the account's original operations. It does
not prove that every collection or scope restriction disappears.

Changing a role definition retains its holders' assignment boundaries. If the
source holds that role, directly or through a verified group, calculate usable
new execution or delegation paths from the resulting actions and those actual
boundaries. Editing another person's role does not yield their credentials or
make the editor a member. Do not add a role-to-member compromise path merely
because the definition is editable. Creating a powerful role without assignment
authority is also insufficient by itself.

The edge is non-traversable. The current security-role nodes have no outgoing
relationships, so making this incoming edge traversable would not supply a
continuation to a device or site. Keep it for inspecting the editable role and
remediating the source of authority. Calculate usable execution and delegation
outcomes separately. Do not make `SCCM_IsAssigned` traversable or add shared
role-to-device edges that leak one holder's assignments to another.

| Considered alternative | Why it was not selected |
|---|---|
| Omit role modification because the editor could only grant operations already held. | The premise contradicts the saved experiment: Security Roles Modify was used to obtain previously absent site actions and SYSTEM execution. |
| Treat any role modification permission as immediate hierarchy-wide control. | Discards who holds the editable role and the boundaries of their assignments. Derive the usable consequences rather than assuming them. |
| Treat changing a role as compromising every account assigned to it. | Changing a permission definition does not supply those accounts' credentials or make the editor a member. |
| Make ordinary role membership traversable to reuse the role-control path. | Membership and definition modification are different capabilities, and a shared role path can mix holders' boundaries. |
| Omit the definition-control edge and show only derived execution/delegation. | Could show some consequences, but hides which custom role can be altered and why reviewing that role or removing its modification permission matters. |
| Make the role-control edge traversable without an onward route. | Reaches only the role, adding no continuation toward execution or delegation. Keep that fact informational and calculate its complete usable consequences, through the selected AdminScope layout. |
| Treat custom-role Create alone as authority to use or assign it. | The saved tests separated creating a powerful definition from the additional authority needed to assign it. |

### How role modification appears in an execution path

Consider Alice, who holds a custom role over Servers and can modify that role.
Its current operations do not allow her to author and deploy code. If the
evidence proves she can add the needed operations and use them within the
actual scope and collection boundaries, show:

`Alice -> SCCM_HasEffectiveAccess -> SCCM_AdminScope -> SCCM_ModifyRoleToExecuteAsSystemOnDemand -> Server1 (SCCM_ClientDevice)`.

The combined action name remains a proposal for final review, not a registered
kind. It identifies the required edit and the achievable identity/event. The
AdminScope entry represents Alice's verified current authority; the
action-specific consequence describes what she can obtain by exercising it.
Ordinary already-held execution keeps its ordinary action name. Do not add a
direct principal-target copy or imply that a role edit has already occurred.

Also retain the separate informational relationship:

`Alice (AD User) -> SCCM_ModifySecurityRole -> the editable custom role`.

The execution edge describes an obtainable capability that requires changing
the role, not an assertion that its current operation list already grants
execution. This is a calculated potential path; the collector does not edit the
role or execute code to establish it. Use the appropriate one of the four
execution kinds for the achievable Windows identity and execution mechanism;
do not label every role-editing route SYSTEM or OnDemand by default.

For a route requiring a role change, the execution edge's evidence and help
must identify:

- That modification of the role is required before execution is available.
- The editable role and evidence that Alice can modify it and holds it directly
  or through a verified group, or another supported reason she can use its powers.
- Its observed current operations, the missing operations she can add, and why
  the resulting combination is sufficient.
- Each relevant collection/scope assignment, the actual target and executable
  object/deployment mechanism, and any other required steps such as reconnecting
  to observe the revised permissions.

Preserve alternative sufficient routes separately. If Alice also has already-held
execution rights from another assignment, the role-change prerequisite belongs
to this particular route rather than to every way Alice can reach the target.
Editing a role held only by an unrelated account does not by itself justify
Alice's execution edge.

In AdminScope output, preserve the prerequisite in the action-labelled route
or a separately calculated result. Do not attach actors who already hold
execution and actors who must obtain it through indistinguishable paths.
Exact combined-action names and properties still need review. The collector
calculates an allowed sequence; it does not edit the role or execute it.

## Evidence, remediation, and implementation obligations

Each edge's final user-facing help and evidence must explain:

- The actual acting Windows principal and supporting SCCM administrator records,
  roles, operations, collection assignments and security-scope assignments.
- Any group membership chain required to combine permissions for that actor.
- The object, deployment, target and execution mechanism used by that route,
  including whether role modification or another action is necessary first.
- The initial Windows execution identity, timing conditions and any assumed
  escalation or additional controlled AD identity.
- What was read successfully, what remains unknown, and the limits of any
  version-specific evidence. A failed read cannot establish a safe setting.

Keep each route's supporting records together. Flattening all roles, scopes and
collections into unrelated lists must not imply combinations that were never
valid. Multiple routes supporting one relationship must remain distinguishable
in its evidence. Final property names and their representation remain for
schema review.

An alternative is to copy the entire raw permission record onto every edge.
That preserves information but repeats unrelated assignments and makes it
harder to identify the particular route. Keep originals in saved collection
data, attach the relevant grouped support, and reference the granting records.
The opposite alternative, showing only a calculated result without its support,
would prevent an operator from checking the conclusion or selecting the right
remediation.

Explain remediation in terms of the actual cause: remove the relevant role
assignment, narrow its legitimate boundary, or remove the dangerous operations
from a custom role where appropriate. Preserve built-in role assignments as
remediation evidence because their individual permissions cannot be removed.
Role-named attack shortcuts are not needed to retain that information. An existing-deployment
route also requires reviewing the affected object and deployment, rather than
assuming the editor's device collection contains every affected device.

The current collector retrieves lazy administrator `Permissions` and role
`Operations` through individual reads in
[`collectors/privileged.py`](../../src/openhound_sccm/collectors/privileged.py).
[`role_assignments.py`](../../src/openhound_sccm/role_assignments.py) preserves
paired assignments. Add permission interpretation and combinations in
preprocessing, and keep conversion focused on emitting the calculated results.
Evaluate actual operations rather than trusting a role's name or copied-from ID.
An operation number is meaningful together with its object type.

Existing-deployment paths need additional object/deployment/scope/trigger data;
current administrator and role rows alone cannot establish them. Verify the
provider classes, fields, supported versions and required read access before
implementation. Do not imply that unverified candidate data sources are already
collected. Run Script plus access to an approved script does not establish chosen
code: content control and the applicable approval conditions need separate proof.

The saved author-and-deploy combinations establish sufficient working rights,
not universal minimal permission sets. Do not turn a console lookup requirement
into a proved direct-provider authorization minimum. Conversely, a failed read
or unknown setting must not be interpreted as disabled protection or no access.
Using a role's name or copied-from ID as a complete custom-permission definition
would miss changes to its actual operations. Granting an arbitrary-script path
from Run Script alone would skip the separate content and approval controls.

Permission calculations belong in preprocessing because they combine collected
roles, assignments, groups and deployments. Repeating network reads while
converting would make the graph depend on changing inputs and complicate offline
reproduction. Copying the same permission policy into several conversion models
would create several places to maintain each decision. The proposed calculation
uses saved facts once and leaves conversion to emit its results.

When implemented, put these meanings and limitations in each affected edge's
shipped help and the README, keep both hand-maintained schema copies aligned,
and update the relevant architecture section. Keep registered finding definitions
in the separate `bhe-extensions` repository as agreed. This documentation change
adds no runtime dependency, shared-library change or collector behavior.

## Implementing the existing-edge origin change

Resolve each acting Windows principal to its verified node type and
BloodHound-compatible identity. Preserve the SCCM records and original paired
assignments as evidence. Both built-in and custom roles use the same complete
calculation. Create the actor's SCCM_HasEffectiveAccess entry to AdminScope,
then emit the supported action edges from that calculated scope.

Missing or conflicting AD/local identity evidence withholds the unsupported
entry; keep the source record and explain the gap. A name match does not
justify guessing a SID or classifying a computer as a user.

An independently sufficient AD group can enter its scope; ordinary AD
membership then carries its members. Local membership is non-traversable in
the native model, so calculate qualifying principal entries from collected
membership evidence instead of expecting a local-group entry alone to work.
Calculate cross-group combinations for the actual actor. Do not retain a
parallel SCCM_AdminUser-start or direct principal-target permission edge.
Preserve existing native identity IDs; calculated scopes need their own
reviewed reproducible IDs.

Update these dependent surfaces together when implementation is authorized:

- Both hand-maintained SCCM schema copies and emitted edge help: replace the seven
  role-named shortcuts with qualified actions after approval. Permitted starts,
  meanings, evidence and remediation must agree with the selected design.
- README and graph examples: show principal-to-AdminScope entries and scope-origin action edges and retain the
  SCCM-record inspection path as provenance, not a second access representation.
- SCCM administrator control panels: follow the record's verified identity and
  identify the AdminScope results supported by that record. Leaving queries restricted to
  immediate outgoing access from the record would show misleading empty results.
- Saved searches, graph fixtures and finding definitions: replace role-named
  shortcuts with qualified actions. Remove assumptions that calculated
  `SCCM_AllPermissions` starts at SCCM administrator records or direct Windows
  principals; follow the AdminScope entry and action together.
  Final findings remain owned by the separate `bhe-extensions` repository.
- Privilege-zone rules and tests: review source-type assumptions and preserve
  the intended classification policy. Moving an edge does not itself authorize
  broadening who is classified as Tier Zero or changing a rule's enabled state.
- Architecture documentation: explain where effective identities and their
  supporting SCCM records are joined during preprocessing.

Changing only an action's source ID would leave schema help, panels, fixtures
and findings describing the old graph. Update the entry and action together,
without changing existing native identity IDs. Containment, assignments and
independent database/provider authority are not converted into RBAC scope paths.

## Acceptance evidence still required

For multiple application routes with the same source, destination and action
kind, verify one edge with separate complete explanations in the actual entity
panel. Withdrawing one route must preserve the other explanations and their
supporting evidence; withdrawing the final route must remove the unsupported
edge on import. A schedule from one application cannot complete another
application's route. Different action kinds remain distinct. Preserve the
selected collection and unrestricted-site summary rules when checking output.

For the selected AdminScope output, compare reachable actor/target pairs and
the achievable execution identity, trigger and prerequisites with an independent
expected-capability list. Include Alice's split-group combination, Bob's
insufficient membership, actors sharing a common subset with different personal
extras, and role-editing routes. Compare actual graph size including supporting
records; record any path-length or evidence-presentation differences. Fresh,
stale, missing and misidentified user-activity records need positive and negative
checks after the source fields are verified. Check ages just below, exactly at
and just above seven days; a fresh inventory of old activity must remain stale.
Distinguish conditional paths from observed execution and from claims of current
sessions.

Check the selected unrestricted-administrator summary with positive and negative
cases: verified global authority, a restricted Full Administrator assignment,
restricted object scopes, and authority limited to particular sites. Individual
method edges supported only by the summarized grant are omitted; independently
granted restricted routes remain. Remove the broad assignment and recalculate to
prove which routes survive, including complete group-derived combinations. Check
that a later import withdraws obsolete summaries. Validate findings and saved
searches against the site summary rather than interpreting an absent method edge
as absent authority. Site/collection traversal must not bypass user-execution
conditions, and retained HijackDeployed evidence still requires an established
scheduled future operation on each target.

Check both user-context destinations: user-targeted execution reaches the right
AD User with its supporting client retained; device-collection execution as the
logged-in user reaches the right SCCM_ClientDevice with the escalation assumption
explained. Verify SameHostAs where an AD match exists and preserve the execution
edge where it does not. Exercise both timing names. Do not require an identified logged-in
AD User for the device destination, infer a computer-control edge from user
targeting alone, or relabel initial user execution as SYSTEM. A separate valid
SYSTEM route must retain its own evidence and SCCM client destination; the
separate site-server execution route identifies its actual server.

For the short application names, preserve separate SYSTEM and user explanations
even when both support an edge with the same source and destination. Check the
identity the actor can configure, then recheck the usable execution event under
that configuration. Do not infer SYSTEM solely from the destination or combine
one route's SYSTEM rights with another route's scheduled operation.

The saved studies establish important boundaries on PS1, version 5.00.9128.1000;
they do not validate the future collector calculations. Require positive and
negative checks for each supported route, modified custom roles, split role and
group grants, restricted collections/scopes, missing details, and unsupported
execution conditions. Verify that user execution remains labelled as such even
when traversable, that role editing cannot borrow another holder's boundaries,
and that Add-only delegation retains its explained prerequisite.

Reprocess the same cached raw facts through the AdminScope calculation and
conversion stages. The independently specified expected capabilities, not old
shortcut presence or a second output mode, establish correctness. Explain
intentional differences from existing output, retain role-specific remediation
evidence and account for unresolved identities. A native role name alone
cannot establish a capability. Check targets, initial identity, event and
prerequisites; measure total graph size, bytes, runtime and peak memory.

Test User, Group and Computer AdminScope entries, supported native local entries,
an actor with no individual SCCM record,
cross-group combinations, an unrelated group member, unresolved/conflicting
identities, and record-panel queries. Validate the actual updated findings and
privilege-zone behavior; a query that merely parses is not proof of correct
classification or finding generation.

The saved delegation tests called All Systems plus All Users a global grant.
Those records use `SMS00001` and `SMS00002`. The retained graph separately identifies
All Users and User Groups as `SMS00004`, with All Users limited by it. Do not
present those tests as independent proof of unrestricted delegation across both
global root collections. Verify the exact proposed unrestricted-grant case.
Microsoft's older collection-class examples also use a different meaning for
`SMS00004`; keep actual lab collection identities and limitations explicit rather
than changing the collector from that historical example.

Additional experiments involving role writes, deployments or execution need
separate scheduling from the concurrent MSSQL/EPA lab work. This document was
prepared from existing code, documentation, saved results and source references;
no live test or new regression run was performed for this documentation update.

## Supporting evidence and references

- [Role assignments and alternatives](../changes/2026-10-26-role-assignments.md).
- [Earlier implemented built-in role traversal decision](../role-account-traversability.md);
  the selected future design replaces those seven role-named attack shortcuts.
- [Permission and role-escalation experiments](../research/sccm-execution-permissions.md),
  including the [saved results](../../tests/integration/permissions/evidence/results.json)
  and [role-to-site experiment](../../tests/integration/permissions/status_filters.ps1).
- [Completed-deployment execution mechanisms](../research/sccm-execution-triggers.md).
- [User targeting, execution identity and placement limits](../research/sccm-user-targeted-deployments.md).
- [Microsoft: client console-user activity and LastConsoleUse](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/client-classes/sms_systemconsoleuser-client-wmi-class).
- [Microsoft: required and available user application deployment](https://learn.microsoft.com/en-us/troubleshoot/mem/configmgr/app-management/understand/user-deployment-technical-reference).
- [Microsoft: role-based administration](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/deploy/configure/configure-role-based-administration),
  including immutable built-in roles, accessible custom-role editing and
  deployment using objects readable through another role.
- [Microsoft: script authoring, approval and running](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts).
- [SpecterOps: CanRDP and its traversal limitation](https://bloodhound.specterops.io/resources/edges/can-rdp).
- [Microsoft: historical collection-class examples](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/collections/sms_cm_res_coll_collectionid-server-wmi-class).

## Technical evidence: draft Cypher examples

These queries support technical review and do not need to be repeated in the main Mermaid explanations.

### Draft membership queries

These are hypothetical graph-reading examples, not implemented queries or
registered schema definitions. `SCCM_AdminScope` is the selected calculated-node
name; exact properties and schema still need review. `SCCM_HasExecutionTarget`
is a rejected alternative helper name. Alice, Servers, Client1
and Client2 are example names. A Cypher `MATCH` can follow informational edges
too; returning a path does not itself mean BloodHound treats it as traversable.
Traversability must be specified separately in the reviewed graph schema.

First, ordinary membership records a fact, not a complete actor capability:

```cypher
MATCH (collection:SCCM_Collection {name: 'Servers'})
      -[:SCCM_HasMember]->(device:SCCM_ClientDevice)
RETURN collection.name, device.name;
```

Assume this lists Client1 and Client2. One design would make that member
relationship traversable and admit only complete attack capabilities into the
collection:

```cypher
MATCH path = (actor:User {name: 'Alice'})
      -[:SCCM_HasEffectiveAccess]->(access:SCCM_AdminScope)
      -[:SCCM_DeployApplication]->(collection:SCCM_Collection {name: 'Servers'})
      -[:SCCM_HasMember]->(device:SCCM_ClientDevice)
RETURN path;
```

This is valid only if Alice's complete route covers both devices. It uses fewer
relationships than preserving raw membership plus a second execution link for
each member. Every traversable entry must satisfy the same whole-population
condition; do not let Read, collection editing or fixed-script permission become
an arbitrary-execution entry. User and Group member destinations also need their
own capability checks before making a shared membership kind traversable.

The alternative keeps ordinary membership informational and adds a separate
execution-target relationship:

```cypher
MATCH path = (actor:User {name: 'Alice'})
      -[:SCCM_HasEffectiveAccess]->(access:SCCM_AdminScope)
      -[:SCCM_DeployApplication]->(collection:SCCM_Collection {name: 'Servers'})
      -[:SCCM_HasExecutionTarget]->(device:SCCM_ClientDevice)
RETURN path;
```

This distinguishes raw members from validated execution destinations. For
example, a user collection's Group resource must not automatically become a
user execution destination, nor should a recipient lacking the agreed client
evidence acquire a predicted execution path merely through membership. The
extra relationship type makes that distinction explicit. Its cost is additional
schema/help and, if raw membership is also retained for the same pairs,
additional edges and output storage. Include that cost in the comparison.

Both designs still fail if Alice reaches the collection with rights affecting
only Client1 while its outgoing execution links reach both. This query would
expose the false Client2 path in that invalid layout:

```cypher
MATCH falsePath = (actor:User {name: 'Alice'})
      -[:SCCM_HasEffectiveAccess]->(access:SCCM_AdminScope)
      -[:SCCM_HijackDeployedApplication]->(collection:SCCM_Collection {name: 'Servers'})
      -[:SCCM_HasExecutionTarget]->(device:SCCM_ClientDevice {name: 'Client2'})
RETURN falsePath;
```

The selected output for that narrower capability avoids the shared collection:

```cypher
// AdminScope output: the calculated result reaches only the affected client.
MATCH path = (actor:User {name: 'Alice'})
      -[:SCCM_HasEffectiveAccess]->(access:SCCM_AdminScope)
      -[:SCCM_HijackDeployedApplication]->(device:SCCM_ClientDevice {name: 'Client1'})
RETURN path;
```

Filtering the false Client2 result out of a saved query does not repair the
graph's traversable attack paths. The collector must emit the correct structure.
The separate execution-target relationship was considered for distinguishing
facts from execution targets, but adds repeated edges without solving different
actor-specific member lists on a shared collection. The owner accepted reusing
HasMember for verified whole-collection summaries instead. Retain this alternative
and its rationale in the final explanation; do not present it as technically
impossible.
