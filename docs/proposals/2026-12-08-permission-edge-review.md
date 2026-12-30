# SCCM permission edge review and refinement

Status: draft for discussion, updated December 16, 2026.

This proposal records recommendations from the review of
[SCCM permission-based edge documentation and design](2026-11-20-sccm-permission-edges.md).
Its purpose is to simplify implementation, turn general conditions into precise
rules, and identify cases that could produce incorrect attack paths.

The owner agreed to replace role-named attack shortcuts with explicit execution
and delegation paths, preserving role names and remediation in the supporting
assignments. The corresponding sections of the existing design now reflect that
choice. The owner also selected SCCM_DeployApplication and
SCCM_HijackDeployedApplication, with an existing scheduled future execution
operation required for the hijack edge. Verified unrestricted administration
uses a site-level SCCM_HasFullControl summary; separately granted restricted
routes remain visible when they would survive removal of the broad grant.
The selected short application names cover both SYSTEM and user execution;
each route's explanation must state its initial execution rights prominently.
The same Deploy/HijackDeployed naming pattern is selected for baselines, classic
packages and task sequences. These four deployment families are not a claim to
cover every SCCM execution method.
When several applications independently justify the same action from the same
AdminScope to the same target, emit one edge with separate route explanations
in its entity panel. Preserve the evidence and remediation for each route.
Remaining choices are identified below.
These design decisions authorize no collector, schema, shared-library, or lab
changes.

Current collector/schema names remain SCCM_AllPermissions and
SCCM_AssignAllPermissions. The selected future design uses SCCM_HasFullControl,
SCCM_AssignFullControl and SCCM_ModifyRoleToFullControl; no implemented kind is
renamed by this document.

## Decisions already established

Retain these selections while refining the unresolved details:

- Calculate permissions once, during preprocessing, using collected facts.
  Conversion emits the calculated results without further network reads.
- Enter SCCM_AdminScope from the verified acting Windows principal through
  SCCM_HasEffectiveAccess. Keep SCCM administrator records and their paired
  assignments as supporting evidence.
- Use the single AdminScope output. Do not add a direct-output mode or duplicate
  principal-to-target permission paths.
- Use one edge for the same source, destination and action kind, preserving each
  independently sufficient application route as a separate explanation in the
  edge entity panel. Removing one route leaves the others visible and supported
  by their own evidence.
- Preserve the actual execution identity and whether the actor arranges execution
  or relies on an existing scheduled future operation. Application routes use
  SCCM_DeployApplication and SCCM_HijackDeployedApplication. Run Scripts uses
  SCCM_RunScript for complete execution and the separate non-traversable
  SCCM_RunScriptWithApproval for approval-dependent information. The latter
  requires chosen-code control and execution rights, with another approver's
  approval as the only missing step; Run-only fixed-script access is excluded.
  SCCM_RunStatusFilter is selected for execution on the actual site-server
  Computer, with chosen-command control and a usable matching event. The selected
  deployment family also includes DeployBaseline, DeployPackage and
  DeployTaskSequence and their HijackDeployed counterparts, all prefixed SCCM_.
  Keep the selected application names for both SYSTEM and user execution,
  stating the initial rights clearly
  in each route's explanation rather than adding identity suffixes.
- Use SCCM_ClientDevice for client SYSTEM execution and device-targeted user
  execution. Use the verified AD User for user-targeted user execution. The
  separate status-filter route identifies its actual site-server Computer.
- Preserve the selected potential-path conventions: conditional user execution,
  the seven-day activity limit relative to the collection snapshot, possible
  local escalation on device-targeted user execution, and the explained extra
  identity prerequisite for Add-only delegation. Qualifying conditional user
  routes remain eligible with --disable-possible-edges.
- Combine permissions inherited through verified memberships for the actual
  actor. Do not give a group its members' private additional permissions.
- Require complete coverage before using a collection to summarize an execution
  capability. Otherwise reach only independently qualifying targets.
- Retain SCCM_DeployApplication, SCCM_DeployBaseline, SCCM_DeployPackage and
  SCCM_DeployTaskSequence to a confirmed empty device collection when each
  method's chosen-code control and deployment authority are established. State
  the empty membership and absence of current device targets in the panel. A
  failed or incomplete membership read does not establish emptiness.
- Preserve role-specific explanations and remediation, including removal of a
  built-in role assignment when its individual permissions cannot be changed.
- Use explicit execution and delegation relationships for attack paths instead
  of the seven role-named shortcuts. Show the role, collections, and scopes on
  their source `SCCM_RoleAssignment` in Composition. `SCCM_HasFullControl`
  describes administration already held.
- Summarize verified unrestricted administration with SCCM_HasFullControl from
  AdminScope to the affected sites. Omit individual methods supported only by
  that broad grant, retaining their explanations and checks as evidence. Keep
  independently granted restricted routes that survive removal of the broad
  grant. A Full Administrator role name alone does not qualify.
- Keep held administration, delegation, and role-change consequences distinct.
- Use layout B: SCCM_RoleAssignment keeps each source grant's role, assigned
  collections and security scopes together. SCCM_AdminScope represents calculated
  effective permissions across applicable SCCM_AdminUser records, including
  group-backed records reached through verified membership.
- Include SCCM_SecurityScope nodes in Composition, using non-traversable
  supporting relationships. Preserve each granting role's scope/collection
  pairing, highlight the source assignment or association to change, and retain
  independent alternatives. SCCM_HasAssignment and SCCM_Contains are selected as informational support.

## Discussion order and coverage

Discuss one subject at a time and refine its section before moving on. A pending
technical fact should be answered from code, authoritative documentation, or an
appropriately scheduled lab check rather than asking the owner to guess it.

| Subject | Priority | Decision status |
|---|---|---|
| [Role-named attack paths](#role-named-attack-paths) | High | Agreed: explicit actions carry attack paths; assignments preserve role names and remediation |
| [Evidence that stays paired](#evidence-that-stays-paired) | High | Agreed: show every independently verified route in Composition and group alternative grant proofs under each route. Storage and rendered display verification remain open. |
| [Execution categories and route checks](#execution-categories-and-route-checks) | High | Partly agreed: four Deploy/HijackDeployed families; RunScript selected; non-traversable RunScriptWithApproval requires chosen-code control and execution rights with external approval as the only missing step; RunStatusFilter selected for the actual executing site-server Computer; exact source reads, evidence and route checks remain under review; unassessed surfaces tracked in con-8d07 |
| [Collection membership in attack paths](#collection-membership-in-attack-paths) | High | Partly agreed: retain all four selected Deploy actions to a confirmed empty device collection when their own requirements pass, clearly stating no current device targets in the panel; exact traversal and completeness checks remain under review |
| [Shared device targets](2026-11-20-sccm-permission-edges.md#shared-device-targets) | Medium | Selected separate node for matching verified device lists. Start with application deployment. Measure savings and verify actor-specific Composition before using shared lists. |
| [Held and grantable administration](#held-and-grantable-administration) | High | Pending exact grant and coverage checks |
| [Custom role changes](#custom-role-changes) | High | Four traversable consequences, non-traversable approval information and unrestricted role-edit summary selected; summary name, exact route checks and calculation limits remain under review |
| [Sharing calculated access](#sharing-calculated-access) | Medium | Agreed: share only complete identical calculated results with actor-specific proof; site summary for verified unrestricted administration; change behavior selected; exact IDs and import mechanism pending |
| [Identity time and accepted assumptions](#identity-time-and-accepted-assumptions) | Medium | Pending input and failure rules |
| [Documentation and implementation readiness](#documentation-and-implementation-readiness) | Medium | Partly agreed: scope nodes and layout B's RoleAssignment nodes selected; SCCM_HasAssignment and SCCM_Contains selected; source grouping/identity, schema and remaining documentation pending |

## Role named attack paths

### Decision and rationale

The selected design uses explicit execution and delegation relationships for
attack paths. The seven role-named shortcuts are excluded from that output.
Their names do not identify the initial
execution rights, whether a new event can be arranged, or whether delegation or
role editing is required first.

For example, SCCM_ApplicationAuthor can hide reliance on a future application
evaluation. SCCM_SecurityAdministrator can hide the step that grants an
execution-capable role. Checking the conditions before emitting those edges
helps correctness, but does not make the conditions visible in their names.

**Agreed decision:** preserve role names and removable assignments as supporting
evidence, and use the explicit execution/delegation relationships for attack
paths. This supersedes the earlier selection of role-named attack paths.
Role records and their remediation value remain.

These previously proposed role-named attack combinations are no longer selected:

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_FullAdministrator | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ApplicationAuthor | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ApplicationAdministrator | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ComplianceSettingsManager | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_OSDManager | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_OperationsAdministrator | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_SecurityAdministrator | SCCM_ClientDevice |

Show the supporting role and its boundaries on the actual assignment node. Use
the qualified action for traversal. The collector still emits the older
relationships today. Implementation and schema changes require separate approval.

### Worked case for SCCM_HijackDeployedApplication

**Example**

- Alice has Application Author, Production Apps security scope, and the Servers
  device collection.
- Servers contains Client1 and Client2.
- An application in Production Apps has editable detection code and a scheduled
  future evaluation on Client1. No route qualifies on Client2.

**Rule:** Alice can change code that can run again on Client1. Preserve its timing
and exclude Client2.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | SCCM_ClientDevice |
| SCCM_ClientDevice | SCCM_SameHostAs | Computer |

**Proposed paths:** preserve the timing and verified target.

~~~mermaid
flowchart LR
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_HijackDeployedApplication"| Client1["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
~~~

**Composition.** Alice's SCCM administrator record owns the assignment. The
assignment links to the role, scope, and collection that apply together.
Application, deployment, and evaluation facts remain annotations.

~~~mermaid
flowchart LR
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_HijackDeployedApplication"| Client1["Client1: SCCM_ClientDevice"]
    Client1 -->|"SCCM_SameHostAs"| AD1["Client1: Computer"]
    Alice -->|"SCCM_IsMappedTo"| Record["Alice: SCCM_AdminUser"]
    Record -. SCCM_HasAssignment .-> Grant["Alice's author grant: SCCM_RoleAssignment"]
    Grant -. SCCM_Contains .-> Author["Application Author: SCCM_SecurityRole"]
    Grant -. SCCM_Contains .-> Scope["Production Apps: SCCM_SecurityScope"]
    Grant -. SCCM_Contains .-> Servers["Servers: SCCM_Collection"]
    Servers -. SCCM_HasMember .-> Client1
    Servers -. SCCM_HasMember .-> Client2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4 stroke:#1565c0,color:#1565c0,stroke-width:3px
~~~

Legend:

- Solid arrows are traversable in the illustrated proposed layout.
- Dotted arrows are informational.
- Green highlights the selected attack path.
- Blue identifies the role assignment that can be removed to break this route.
- Collection membership explains the target list. The action edge reaches Client1.

Before drawing the path, confirm Alice can modify the scoped object, that its
deployment supports future SYSTEM detection, and that any AD correlation is
verified.

**Remediation:** remove the author assignment or the usable modification/deployment
route. Check other sufficient routes before claiming access is removed.

**Evidence:** the identities and two-client example are illustrative. The
[saved trigger research](../research/sccm-execution-triggers.md) demonstrated
changed detection code running after installation; the proposed graph still
requires its own checks.

### Rejected alternative retaining role named attack paths

~~~mermaid
flowchart LR
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_ApplicationAuthor"| Client1["Client1: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
~~~

This can represent valid potential access if its full conditions are checked.
Its benefit is that the role name remains visible on the attack path. Its cost
is that the relationship name hides the future-event requirement, and other
role names can hide additional required actions. The owner selected explicit
actions with role information in the supporting assignments instead. Red marks
the rejected attack output, not an invalid underlying permission.

### Rejected alternative retaining both attack representations

~~~mermaid
flowchart LR
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_ApplicationAuthor"| Client1["Client1: SCCM_ClientDevice"]
    Access -->|"SCCM_HijackDeployedApplication"| Client1
    linkStyle 0,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
~~~

Both connections can be justified, but the role shortcut remains usable without
the explicit timing name. This adds parallel attack paths and more evidence to
maintain. The selected design preserves role information in the supporting
assignments instead. Green marks the selected path and red the rejected
role-named shortcut.

### Role specific evidence the action routes must preserve

Retiring the shortcuts does not retire these permission and remediation checks.

| Former relationship | Required evidence for the replacement action routes |
|---|---|
| SCCM_FullAdministrator | Respect the assignment's restrictions. A restricted role assignment does not establish unrestricted hierarchy administration. |
| SCCM_ApplicationAuthor | Require editable executable content and a usable deployed execution mechanism. The editor's assigned collections need not contain the affected clients. |
| SCCM_ApplicationAdministrator | Distinguish arranging execution through authoring/deployment from changing an existing deployed object. |
| SCCM_ComplianceSettingsManager | Identify discovery or remediation execution. Disabled remediation does not prevent discovery code from running. |
| SCCM_OSDManager | Identify controlled executable task-sequence content, achievable execution identity, applicable targets, and usable run/rerun conditions. |
| SCCM_OperationsAdministrator | Keep device-deployment and site-server status-filter routes distinct. |
| SCCM_SecurityAdministrator | Identify delegation or role editing required before execution, including any additional controlled identity assumption. |

## Evidence that stays paired

### Selected edge and explanation rule

**Agreed decision:** use one graph edge when the source, destination and action
kind are the same. Explain each independently sufficient application route
separately in that edge's entity panel. Different applications do not require
duplicate parallel edges of the same kind between the same nodes. Different
action kinds, such as DeployApplication and HijackDeployedApplication, remain
distinct.

For the agreed example, Alice has Application Author over the Production Apps
security scope, with Servers as her assigned collection. Payroll has editable
detection code and a scheduled evaluation on Client1. Inventory has an editable
installation command and a scheduled installation on Client1. Assume both routes
independently pass their remaining execution and delivery checks. Their
deployment targets must be established; the editor's collection assignment
alone does not establish those targets.

Emit one SCCM_HijackDeployedApplication edge from Alice's AdminScope to Client1.
Use the same attack-path and Composition layout as the
[worked hijack case](#worked-case-for-sccm_hijackdeployedapplication), retaining
each application's unmodeled facts separately below the supporting graph.
In the panel, give Payroll and Inventory separate explanations that identify
their executable components, granting assignments, execution rights, targets,
scheduled operations, required conditions and remediation. These application
names and the proposed display are an illustrative example, not a new lab result
or approval of application/deployment node kinds.

If Payroll ceases to qualify, remove its explanation while retaining Inventory's
complete route. An independently supported edge remains until no qualifying
route supports it, subject to the selected collection and unrestricted-site
summary rules. Never reuse Payroll's schedule to complete Inventory's route.
**Selected Composition grouping.** Show every independently verified route for
the selected edge. Group alternative complete grant proofs under the execution
route they support, keeping each proof's own assignments and boundaries.
Shared nodes can appear once if the display still identifies which evidence
belongs to each route and proof. Include all required assignments within a
single proof when they work together.

For `SCCM_DeployApplication`, Composition shows who controls the code, who can
deploy it, why it reaches the target, and which grant or membership to change.
When Alice and Bob share an AdminScope, keep their proofs attributable to each
actor. Use the selected path's actor when available. If the edge is opened on
its own, show clearly labeled proofs by actor or a way to choose the actor.
Validate the panel behavior in BloodHound. [Worked deployment Composition](../edges/SCCM_DeployApplication.md#composition-when-actors-share-an-adminscope)

| Execution route | Independently sufficient proofs | Required execution evidence |
|---|---|---|
| Payroll detection on Client1 | Grant A or grant B. Payroll is covered by both scopes. | Payroll's verified future detection evaluation |
| Inventory installation on Client1 | Inventory grant | Inventory's verified future installation |

On a fresh assessment after revoking Payroll grant A, Payroll still qualifies
through grant B and Inventory is unaffected. After revoking both Payroll grants,
Inventory still supports the edge. Validate these cases using independent
collector snapshots and inspect the Composition display. Exact storage fields
and rendering still need verification.

### Problem

One attack relationship may have several independent supporting routes. Merging
all role IDs, scope IDs, objects, clients, and conditions into separate lists
would lose which facts belong together.

The current
[duplicate-edge calculation](../../src/openhound_sccm/transforms.py)
groups by start, end, and kind and unions assignment evidence. That established
format does not provide the grouped route explanations required by this design.
This is a constraint on the proposed extension, not a claim that the current
collector already implements and corrupts these new routes.

[OpenGraph edge properties](https://bloodhound.specterops.io/opengraph/developer/edges)
accept strings, numbers, booleans, and arrays of primitive values. They do not
accept nested objects or arrays of objects.

### Evidence format recommendation and alternatives

The [relationship panel context](https://bloodhound.specterops.io/opengraph/developer/entity-panel-content#relationship-context)
includes the selected edge's properties, kind and ID, plus its source and
target node contexts. A schema template renders Markdown from that context.
It can build an Explore link containing Cypher, following the
[GitHub schema example](https://github.com/SpecterOps/openhound-github/blob/main/extension/schema.json).
Graph traversal for that link takes place in Explore.

For the first display check, use one edge with two routes and one unrelated
assignment. The panel should explain both routes and show Payroll's two
alternative proofs. An Explore link should return only the supporting paths
identified by the evidence for the selected edge. Verify this with a small
fixture before choosing property names or promising a particular rendering.
Panel sections are static, so the Markdown can list variable numbers of
routes within a single declared Composition section.

#### Composition fixture for the selected edge

Use a synthetic SCCM_HijackDeployedApplication edge from Alice's AdminScope to
Client1. Give Alice four assignment nodes so the fixture can catch a query
that returns every assignment on her administrator record.

| Route shown in the panel | Complete proofs on the edge | Execution event |
|---|---|---|
| Payroll detection | Payroll grant A or Payroll grant B | Future detection evaluation |
| Inventory installation | Inventory grant | Future installation |

The fourth assignment belongs to Alice but has no part in either proof. Use the
selected edge's supporting assignment IDs to restrict the Explore query. The
expected graph shows the three contributing assignments and their existing
supporting relationships. The panel must show that either Payroll grant is
sufficient and associate the Inventory grant only with Inventory. The fourth
assignment must be absent from both views. A fixture variant with no evidence
should display an evidence gap without generating an unrestricted Explore link.

The local Go renderer can exercise the property-driven text and link template.
Its input exposes Properties for this test. Verify endpoint context, query
execution and the rendered Explore paths separately in BloodHound. The
fixture describes expected behavior and leaves the edge property format open.

Keep each independent route in a separate structured preprocessing record.
Associate the actor, supporting assignments and memberships, object and
deployment, target, execution identity, event, prerequisites, and observation
times in that record.

Select a supported emitted format before sharing AdminScope results. A candidate
is a separate JSON string for each route, with a concise readable explanation and
references to the granting records. The collector already represents role
operation records as JSON strings; that convention is a useful starting point.
Property names, identifiers, the precise panel presentation, and size limits
still need review. The owner selected separate route explanations; this does
not yet select JSON strings or establish that the current panel renders them
as intended.

Putting native nested objects directly on an edge is unsupported. Flattening all
routes into unrelated lists loses the needed pairings. Copying every raw
permission record onto every edge preserves excess information and makes the
actual cause harder to identify.

For a shared scope, preserve which entry principal qualifies through which
supporting route for each outgoing action. A list of all actors followed by a
list of all evidence does not establish those associations.

### Required checks

Create two independently sufficient routes to the same target. Verify that both
explanations survive collection, preprocessing, conversion, import, and display
on one edge with the same source, destination and action kind.
Remove one route and confirm the other remains valid without inheriting the
removed route's prerequisites. Inspect the real rendered explanation as well as
the serialized data.

Remove the final qualifying route and verify that the next collector output omits
the unsupported edge. Include a negative case where
only one application has editable code and only the other has a scheduled future
operation; neither qualifies by combining their unrelated facts. Confirm that
DeployApplication and HijackDeployedApplication still produce distinct action
edges when both independently qualify.

## Execution categories and route checks

### Selected application names and scheduled future execution

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_Collection |
| SCCM_AdminScope | SCCM_DeployApplication | User |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | SCCM_Collection |
| SCCM_AdminScope | SCCM_HijackDeployedApplication | User |

These selected application names replace the earlier generic execution names
for this workload. Actions remain traversable when their complete route passes
the required checks. Existing destination and collection-coverage rules remain.
The actual initial Windows rights must still be established; a client-device
destination alone does not distinguish SYSTEM from logged-in user execution.
**Agreed decision:** retain the same short application edge name for both cases.
Both device-targeted application cases end at SCCM_ClientDevice. Explain their
execution rights in the edge entity panel rather than changing the name or
destination to distinguish them. User-targeted execution as a user retains its
verified AD User destination.

State SYSTEM or logged-in-user execution prominently for each route in that
panel. Explain whether the actor can change the execution setting and which
rights are established after that change. Retain any required user-session
conditions alongside the route.
Explain the accepted possible local escalation separately from the initial user
rights. Do not label that initial execution SYSTEM because the edge reaches a
client device. If several routes support one edge, keep each execution identity
paired with its own assignments, executable component, targets, event and checks.
The panel is the selected place for this explanation. Exact evidence fields and
verification of the rendered explanation remain for review.

SCCM_DeployApplication means the actor can supply chosen executable code and
arrange a usable application deployment to the destination. The application may
be created or an existing application may be changed. Do not require application
Create permission when a supported Modify-and-deploy sequence is sufficient.
Deploy permission to run fixed prepared code alone is insufficient.

SCCM_HijackDeployedApplication means the actor can change executable content in
an application with an existing deployment and a scheduled future operation
capable of executing that changed content on the destination. The future
operation is part of the edge's eligibility rule and is implied by its name.
A past deployment, completed one-time installation, or possible future user
click alone does not satisfy that rule.

Identify the executable component and the scheduled operation it will use.
A scheduled application evaluation can support changed detection code when that
route is established; it does not by itself establish that a changed installation
command will run. Missing or unread scheduling evidence withholds that hijack
route while leaving independently supported routes available.

The hijack route can include additional authorized acceleration, such as a
notification. Preserve that action and its permissions separately; its presence
does not remove the requirement for an established scheduled future operation.

### Selected names for other deployment families

**Agreed decision:** use these six names alongside the two selected application
names, rather than separate CreateAndDeploy and ModifyAndDeploy families:

| Deployed object | Actor can arrange deployment | Actor can hijack an established scheduled future run |
|---|---|---|
| Configuration baseline | [SCCM_DeployBaseline](../edges/SCCM_DeployBaseline.md) | [SCCM_HijackDeployedBaseline](../edges/SCCM_HijackDeployedBaseline.md) |
| Classic package/program | [SCCM_DeployPackage](../edges/SCCM_DeployPackage.md) | [SCCM_HijackDeployedPackage](../edges/SCCM_HijackDeployedPackage.md) |
| Task sequence | [SCCM_DeployTaskSequence](../edges/SCCM_DeployTaskSequence.md) | [SCCM_HijackDeployedTaskSequence](../edges/SCCM_HijackDeployedTaskSequence.md) |

Deploy requires chosen-code control and authority to arrange a usable deployment.
Creating a new object is not mandatory when changing and deploying an existing
one is sufficient. HijackDeployed requires chosen-code control through an
existing deployed object and an established scheduled future operation capable
of executing that changed code on the target. Neither a historical deployment
nor permission to deploy fixed prepared code is sufficient.

All four selected Deploy actions retain their edge to a confirmed empty device
collection when the actor's own code-control and deployment requirements pass.
The panel states confirmed emptiness and no current device targets. This
records deployment authority; it supplies no future member, missing permission
or scheduled future operation for a HijackDeployed action.

Keep the actual executable component in the evidence: the configuration item
used by a baseline, the program used by a classic package, or the command/script
step used by a task sequence. The names do not approve new execution identities,
endpoint combinations, permission minima or schema fields. Complete their exact
source/destination tables and workload-specific route checks before implementation.

### Coverage of deployment and other execution methods

The four deployment families cover the object types in the saved deployment
studies. They do not encompass every SCCM remote-execution method. The existing
[permission study](../research/sccm-execution-permissions.md) also establishes
Run Scripts and site-status-filter execution as separate mechanisms. Run Scripts
now has the selected SCCM_RunScript and non-traversable
SCCM_RunScriptWithApproval names. Site-status-filter execution uses the selected
SCCM_RunStatusFilter name; do not force these methods into Deploy or HijackDeployed.

| Mechanism | Place in the design | Evidence and remaining boundary |
|---|---|---|
| Application executable content | DeployApplication / HijackDeployedApplication | Installation-command and detection-code routes have saved lab evidence. Uninstall and repair commands belong to this family conceptually, but need their own usable-event and permission checks; the saved tests do not prove every application component. |
| Configuration-item discovery or remediation in a baseline | DeployBaseline / HijackDeployedBaseline | Changed discovery execution was demonstrated with remediation disabled. Verify the deployed baseline references the changed item revision and that the specific discovery/remediation script will execute. |
| Classic package program | DeployPackage / HijackDeployedPackage | Saved command-change, repeating-deployment and rescheduling cases apply. A software-update deployment package is a different object; its name does not make it covered here. |
| Task-sequence executable step | DeployTaskSequence / HijackDeployedTaskSequence | Saved command-step execution applies. Check the changed step is enabled, reachable under its conditions and executed with the established identity. |
| Run Scripts | SCCM_RunScript; separate non-traversable SCCM_RunScriptWithApproval | The complete execution action requires code control, valid approval and target authority. The informational kind requires chosen-code control and execution rights, with another approver's approval as the only missing step. Run-only fixed-script access qualifies for neither kind. |
| Status-filter command | SCCM_RunStatusFilter | Check site-object permissions, command control and a usable matching status event. Reach the actual site-server Computer; no SCCM client or device deployment is required. |

Microsoft documents
[script execution and author/approval controls](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts)
and [status-filter commands on the site server](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/use-status-system).
These support the feature distinctions, while the saved study records the tested
permission combinations on PS1 version 5.00.9128.1000. Application
[uninstall/repair commands](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-applications)
and [task-sequence command/script steps](https://learn.microsoft.com/en-us/intune/configmgr/osd/understand/task-sequence-steps)
are documented features, not additional successful experiments in this review.

The owner requested a separate to-do for the unassessed surfaces:
[Assess remaining SCCM execution surfaces](../../.tickets/research-assess-remaining-sccm-execution-surfaces-con-8d07.md).
Its checklist covers console extensions, third-party software updates, Remote
Control, untested executable components, and indirect content/targeting routes.
It also links the existing client-push task so that research is not duplicated.
The task retains the required checks and starting source references.

These are follow-up candidates, not newly approved collector functionality or
established attack paths. Run Scripts and status-filter definitions continue in
the active design below. Keep a supported/unassessed/excluded entry for each
surface in the final route table rather than label the design exhaustive.
No new live experiment was performed for this review.

### Proposed Run Scripts and status-filter actions

The owner selected SCCM_RunScript for complete execution and a separate
non-traversable SCCM_RunScriptWithApproval edge. Its selected eligibility is
chosen-code control and execution rights, with another approver's approval as
the only missing step. Run-only access to fixed prepared scripts is excluded
from both kinds. SCCM_RunStatusFilter is selected for chosen-command execution
through a usable matching event on the actual executing site-server Computer.
None of these design decisions authorizes code or schema edits.

| Source kind | Relationship kind | Destination kind | Design traversal/status |
|---|---|---|---|
| SCCM_AdminScope | SCCM_RunScript | SCCM_ClientDevice | Traversable; name selected |
| SCCM_AdminScope | SCCM_RunScript | SCCM_Collection | Traversable with complete coverage; name selected |
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_ClientDevice | Non-traversable; name and chosen-code eligibility selected |
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_Collection | Non-traversable; name and chosen-code eligibility selected |
| SCCM_AdminScope | SCCM_RunStatusFilter | Computer | Traversable; name and site-server destination selected |

- [SCCM_RunScript](../edges/SCCM_RunScript.md): establish chosen-code
  control, valid approval under the observed policy and authority to request
  execution on qualifying clients. Create, Approve and Run combined do not
  bypass the default restriction on approving one's own script. A whole-device-
  collection summary still requires complete coverage.
- [SCCM_RunScriptWithApproval](../edges/SCCM_RunScriptWithApproval.md): preserve
  approval-dependent information without creating an attack path. Its panel must
  identify the outstanding approval and avoid implying another person cooperates.
  Establish chosen-code control and execution rights first; Run-only fixed-script
  access does not qualify. Unknown approval policy is not a proved missing step.
- [SCCM_RunStatusFilter](../edges/SCCM_RunStatusFilter.md): establish site
  authority, chosen-command control and a usable matching status event. Reach
  the actual executing site-server Computer, without requiring a client or
  using the assigned device collection as the action boundary.

Each draft includes attack-path and Composition diagrams, rejected alternatives,
cause-specific remediation, saved evidence and remaining checks. The Run Scripts
self-approval-enabled example requires verification; the saved tests established
default self-approval denial, not that alternate complete route. Do not assume
another approver cooperates or that a script edit preserves approval.

### Permissions and execution identity

The [saved application comparisons](../research/sccm-user-targeted-deployments.md#permission-results)
on PS1 version 5.00.9128.1000 found no separate SYSTEM-versus-user permission for
the tested script-installer applications:

| Tested authority | What it established |
|---|---|
| Application Read plus the target collection's Read, Read Resource and Deploy Applications | The same combination deployed existing applications configured for either identity, to user or device collections. It did not establish control of their code or permission to change the identity setting. |
| Application Read and Modify, with no collection permissions | The actor changed the saved deployment-type setting from User to System and from System to User. A Read-only control was refused. |
| Application Read, Create and Modify plus the deployment combination | The same actor supplied code and achieved both execution identities in the tested user- and device-collection cases. |

Application security scopes and assigned target collections still restrict which
objects and targets the actor can use. Permission to deploy fixed existing code
alone remains insufficient for the proposed chosen-code execution edges.

Microsoft describes the installation identity as a deployment-type setting in
[application User Experience options](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-applications#deployment-type-user-experience-options)
and exposes it through
[Set-CMScriptDeploymentType](https://learn.microsoft.com/en-us/powershell/module/configurationmanager/set-cmscriptdeploymenttype?view=sccm-ps#-installationbehaviortype).
The permission conclusions above come from the saved lab comparisons, rather
than an inferred permission requirement in those reference pages.

Evaluate the identity an actor is allowed to configure. A current User setting
is not a permanent restriction where the actor can change it to System. Then
recheck whether that changed executable component has a usable run event on the
target. Saving a new identity setting alone does not prove future execution or
satisfy HijackDeployed's scheduled-future-operation rule.

Do not extend this application result to every SCCM method. For example,
[Run Scripts starts under the system/computer account](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts#target-machine-execution).
Its permissions and author/approval rules differ from application editing.
Starting a script as SYSTEM does not by itself establish execution as a particular
AD User. Other workload and identity combinations require their own checks.

Verify that both identities can remain separately explained when they share the
same edge name and destination. Missing conditions for one must not borrow the
other's schedule, session evidence or rights, or suppress the valid alternative.

### Earlier execution categories retained as calculation requirements

OnDemand means the actor can arrange a usable execution event, including a new
deadline. It does not promise immediate execution. OnNextRun means the route
relies on an established future execution mechanism that the actor does not need
to arrange. Both remain subject to the selected delivery and session conventions.

An existing object can support either category. Classify the actual sequence,
rather than assigning OnNextRun merely because the object already exists.
Where both categories have independently sufficient routes, preserve their
separate explanations.

The following earlier generic names describe the identity/timing combinations
being checked. They are not the selected deployment output names. The selected
deployment names above take precedence; reconcile the script and status-filter
names before final schema approval. Identity remains a calculation requirement
and a prominent part of each explanation, not an application-name suffix.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ExecuteAsSystemOnDemand | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ExecuteAsSystemOnDemand | SCCM_Collection |
| SCCM_AdminScope | SCCM_ExecuteAsSystemOnDemand | Computer |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnDemand | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnDemand | User |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnDemand | SCCM_Collection |
| SCCM_AdminScope | SCCM_ExecuteAsSystemOnNextRun | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ExecuteAsSystemOnNextRun | SCCM_Collection |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnNextRun | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnNextRun | User |
| SCCM_AdminScope | SCCM_ExecuteAsUserOnNextRun | SCCM_Collection |

Computer is reserved here for the actual site-server status-filter route.
Collection destinations are eligible whole-device-collection summaries.
User-targeted user execution reaches each independently qualifying AD User.

### Checks retained from the earlier execution categories

| Relationship | Checks and failure cases |
|---|---|
| SCCM_ExecuteAsSystemOnDemand | Establish chosen-code control, an actor-arranged event, and achievable SYSTEM execution on the destination. Fixed prepared code alone is insufficient. Status filters need the relevant site authority and usable event, and reach the actual site server. |
| SCCM_ExecuteAsUserOnDemand | Apply the selected User/client destination split. Distinguish an unidentified recipient from an unsupported logon condition. A device destination needs usable execution conditions even when no recipient AD identity is required. |
| SCCM_ExecuteAsSystemOnNextRun | Identify the exact executable component and future mechanism. An editable installation command and editable detection code have different execution conditions. A completed one-time package or task sequence does not establish another run. |
| SCCM_ExecuteAsUserOnNextRun | Keep the user, client, object/deployment, activity, and future event paired. Activity on Client1 cannot fill a delivery gap for Client2. Membership, historical installation, and primary-device association alone are insufficient. |

Assess changes the actor is permitted to make. A mutable current User setting is
not a permanent ceiling on execution rights. Conversely, do not assume every
workload permits the context change demonstrated for applications.

### Routes that need separate table rows

The implementation specification should list exact source classes/fields,
required operations and boundaries, code control, execution identity, event,
accepted assumptions, and evidence status for each of these routes:

| Route | Boundary that must remain explicit |
|---|---|
| New application authoring and deployment | Chosen-code creation/modification and deployment authority must be held by the actor over compatible objects and targets. |
| Existing application installation command | An actual future installation or reexecution event must run the changed command. |
| Existing application detection code | Evaluation can execute detection even after installation; do not require a new installation merely to represent this mechanism. |
| Existing configuration-item discovery | Discovery can execute with remediation disabled when an applicable baseline evaluates it. |
| Accelerated baseline publication/evaluation | Preserve required access to both the item and parent baseline, plus any notification action used by this route. |
| New package or task-sequence deployment | Check creation/content control, the matching deployment operation, and supported target execution settings. |
| Existing recurring package or task-sequence deployment | Preserve recurrence and rerun conditions. The saved experiments used notification rights; a passive no-notification wait was not separately demonstrated for these workloads. |
| Rescheduled package or task-sequence deployment | Changing the deadline has its own deployment permission requirement; object Modify does not supply it. |
| Run Scripts | Running fixed approved code is insufficient. Check chosen-code control, approval state, author restrictions, hierarchy settings, and target collection authority. |
| Site status filter | Check the site object's scope and usable event. Device collection membership is not the site-action boundary. |

Content delivery checks must fit the executable component. A route using an
inline command does not automatically require the same content distribution as
a route depending on source files.

Do not combine Create, Approve, and Run through groups and conclude that one
authenticated person can bypass the separate-author requirement. Updating a
script also has version-specific permission and approval consequences in the
[saved permission research](../research/sccm-execution-permissions.md).
[Microsoft's script documentation](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts)
separately describes authoring, approval, execution, and the configurable
self-approval restriction.

The route table must distinguish demonstrated sufficient permissions from
unproved minimum permissions. A console lookup failure does not by itself prove
that a lower-level provider operation is unauthorized.

## Collection membership in attack paths

### Problem and recommendation

**Selected traversal.** Keep `SCCM_HasMember` informational for device, User,
and Group destinations. `SCCM_Controls` and collection-level actions can reach
the collection. Membership remains visible in Composition. Reach a device
with a verified direct action or through a separate `SCCM_DeviceTargets` node.
Reach a user through a separately verified user action.

The current
[graph-edge model](../../src/openhound_sccm/models/graph_edge.py)
sets traversability from the relationship kind. Adding SCCM_HasMember to its
allow-list without further changes would affect every emitted instance of that
kind, including User and Group destinations from separate user collections.
Device collections and user collections have different eligible member types.
Even when every member is a device, collection membership alone cannot establish
that an actor's action reaches each device.
[Microsoft's collection guide](https://learn.microsoft.com/en-us/configmgr/core/clients/manage/collections/create-collections)

Evaluate each member-level route using that action's actual target and execution
conditions. Use the [selected shared device targets layout](2026-11-20-sccm-permission-edges.md#shared-device-targets)
to share matching verified device lists across distinct AdminScopes. Direct
device edges remain the baseline for testing the savings and Composition.

Withhold a collection summary when complete qualifying coverage cannot be
established. Preserve independently supported individual targets. The owner
selected retaining SCCM_DeployApplication, SCCM_DeployBaseline,
SCCM_DeployPackage and SCCM_DeployTaskSequence to a confirmed empty device
collection when each method's chosen-code control and deployment authority are
established.
The panel must state confirmed emptiness and no current device execution targets.
See their edge definitions and worked cases:

- [Application deployment](../edges/SCCM_DeployApplication.md).
- [Baseline deployment](../edges/SCCM_DeployBaseline.md).
- [Classic package/program deployment](../edges/SCCM_DeployPackage.md).
- [Task-sequence deployment](../edges/SCCM_DeployTaskSequence.md).

An empty membership result qualifies only after a successful, complete read for
that collection; distinguish genuine zero members from missing, filtered,
failed or truncated observations. Empty membership proves no permissions and
does not supply a scheduled future operation for any HijackDeployed action.
Do not invent future members. Recalculate coverage when membership changes,
including checking new members and emitting only membership supported by the current run.
The owner approved the corresponding reusable
[empty-container authority principle](2026-12-16-general-graph-design-principles.md#preserve-proven-authority-over-a-confirmed-empty-container).
It preserves established authority while requiring separate proof for any
member-level target.

### Checks

- Audit every traversable entry to a collection, including existing containment
  and infrastructure paths. Collection Read or membership editing must not
  inherit execution authority.
- Follow all traversable paths leaving the collection. Check SCCM_SameHostAs and
  any retained user-association paths, not just immediate membership.
- Test device, User, and Group membership, partial population coverage, successful
  empty reads, failed/truncated reads, and unsupported client platforms.
- Confirm each of the four Deploy actions retains proven deployment authority
  for a confirmed empty collection, states zero current targets, and reaches no
  device by another path.
- Check empty-to-populated and populated-to-empty imports, including a new member
  whose execution conditions do not qualify for the particular method.
- Test independent snapshots before and after a verified membership or capability
  change. Check the edges in each run output.

The separate `SCCM_DeviceTargets` node preserves the conditions of its incoming
action. Verify that every entering scope qualifies for every device on the list
and that site-control or collection paths cannot enter it.

### Four collection coverage diagrams retained for implementation

The owner requested retaining these four simplified attack-path illustrations.
They apply the selected collection rule; they are not live lab results or
approval of new kinds. The source in each case is Alice's calculated AdminScope.
Complete Composition still retains her verified identity, administrator records,
RoleAssignment nodes, role/collection/security-scope references and the
method-specific execution evidence, as required by the edge references.

Legend for all four diagrams:

- Solid green arrows highlight justified attack paths.
- Dotted arrows show verified collection membership for Composition.
- Red arrows explicitly labelled REJECTED are comparisons; do not emit them.
- Notes inside a device label describe evidence, not additional node kinds.

#### Only Client1 has a future package execution

Alice can modify chosen program code under a Package Operator custom role over
Production Packages and Servers. Assume all other package hijack requirements
pass on Client1. She cannot reschedule, redeploy or otherwise arrange another
run. Client1 has a verified future execution; Client2 completed its one-time
program and the deployment is configured never to rerun. There is no other
qualifying route to Client2 in this example.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_HijackDeployedPackage| C1["Client1: SCCM_ClientDevice; future run verified"]
    S -->|"REJECTED: whole-collection hijack"| C["Servers: SCCM_Collection"]
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice; completed, no future run"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Expected:** retain the individual Client1 hijack; withhold Servers and Client2
for this route. Microsoft documents that
[Never rerun deployed program](https://learn.microsoft.com/en-us/configmgr/apps/deploy-use/packages-and-programs)
prevents reexecution. Verify actual future events and any other usable mechanism;
role editing or other authority that can arrange a new deployment must be
assessed separately rather than assumed absent in every environment.

#### Use the smaller collection when its complete coverage qualifies

Alice holds Application Author and Application Deployment Manager over
Production Apps and Pilot Servers. Pilot Servers contains Client1; Servers
contains Client1 and Client2. Assume her complete application route qualifies
for all of Pilot Servers. She has no route establishing deployment to Client2.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| P["Pilot Servers: SCCM_Collection"]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    P -. SCCM_HasMember .-> C1
    S -->|"REJECTED: outside her deployment boundary"| C["Servers: SCCM_Collection"]
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Expected:** show authority over Pilot Servers and the separately verified
action to Client1. Membership appears in Composition. The evidence supports
neither a Servers-wide action nor an action to Client2.

#### Membership collection is incomplete

Alice's authoring/deployment assignments and Production Apps boundary establish
an independently verified complete route to Client1. Collection of Servers
membership fails partway through. Client1 membership is verified, but the full
membership and qualifying coverage cannot be established. Do not infer an
unseen Client2 or treat the partial list as the complete collection.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice; complete route verified"]
    S -->|"REJECTED: complete coverage unestablished"| C["Servers: SCCM_Collection"]
    C -. SCCM_HasMember .-> C1
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Expected:** retain Client1's independently supported route, withhold the
unsupported whole-collection summary and visibly report the evidence gap.
A partial membership list supplies neither confirmed emptiness nor complete
coverage. Do not fabricate an individual route when its own proof is incomplete.

#### Membership is complete but future execution evidence is incomplete

Alice has the Package Operator grant described in the first case. Servers
membership is complete and both clients are verified members. Client1's chosen
code and future event qualify; Client2's future execution/rerun state is
unavailable. The same lack of authority to arrange another run is assumed.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["SCCM_AdminScope"]
    S -->|SCCM_HijackDeployedPackage| C1["Client1: SCCM_ClientDevice; future run verified"]
    S -->|"REJECTED: Client2 execution unknown"| C["Servers: SCCM_Collection"]
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice; future-run evidence unavailable"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Expected:** retain Client1's route and withhold the collection shortcut.
Describe Client2 as unknown, not confirmed unaffected. The output path resembles
the first case, but the reason and evidence state must remain distinguishable.

#### Collection summary checks and edge-count expectations

A collection summary can show verified authority over a collection. Member
reachability comes from direct action edges or the separate verified device
list. The earlier estimate of one action edge replacing 1,000 device edges
assumed traversable membership. Measure savings with the selected list layout.

Before implementation, check all four cases, complete populated coverage,
confirmed empty deployment authority, multiple incoming collection paths, and
changes across independent snapshots. Assess settings and events the actor can change;
a temporary offline state alone does not establish permanent inability to run.
Do not turn client inventory completeness into an unnecessary per-device gate
where complete deployment authority and the route's real conditions are already
established. Verify that true exceptions do not leak through another path.

## Held and grantable administration

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignFullControl | SCCM_Site |
| SCCM_AdminScope | SCCM_HasFullControl | SCCM_Site |

Both are intended as traversable potential paths, with different meanings.
Independently justified provider/database variants keep their own sources and
explanations; they are outside this ordinary RBAC calculation.

### SCCM_AssignFullControl

Retain the distinction between Add and Modify and the selected Add-only
prerequisite. Add can create an SCCM entry for an existing Windows identity; it
does not create that identity or overwrite the caller's existing entry.

For Modify, identify an existing administrator record whose changed assignments
the actor can use. This can be a personal record or a group-backed record through
which the actor inherits authority. Changing an unrelated account's record does
not by itself give the actor that account's permissions.

Check the granting operation against its actual collection and object-scope
boundaries. Broad Read from another assignment cannot widen Add or Modify.
Restricted Full Administrator delegation must not become an unrestricted grant.

One unresolved technical case is whether several assignments carrying the
granting operation itself can jointly permit an unrestricted assignment.
The broad-Read negative tests do not settle this. Verify it or mark it
unassessed; do not silently require a single assignment or merge every boundary.

Verify the exact unrestricted case using All Systems, All Users and User Groups,
and the required All object-scope coverage. The saved study's All Users case is
not independent proof of that exact pair of roots.

### SCCM_HasFullControl

Define the actual administration already held, separately from authority
obtainable after delegation or a role edit. Both root collection IDs alone do
not prove unrestricted object access or a complete permission definition.
Use the [selected site summary](#selected-site-summary-for-unrestricted-administrators)
when this unrestricted authority is established. Do not apply that summary merely
because an assignment has the Full Administrator role name.

**Current-code follow-up:** the
[existing AllPermissions calculation](../../src/openhound_sccm/transforms.py)
checks the Full Administrator role and both root collections, but does not check
object-scope coverage. This is a potential overstatement to investigate in the
replacement calculation. No corrective edit or lab experiment is authorized by
recording it here.

Tests should cover narrow scopes, narrow collections, split grants, actors
without personal SCCM records, an unrelated existing administrator record, and
already-held versus obtained administration.

### Restricted administrator assignment changes and execution

**Selected consequence:** [SCCM_AssignRoleAndDeploy](../edges/SCCM_AssignRoleAndDeploy.md)
is traversable only when a permitted existing-role assignment to an identity the
actor can use establishes a complete chosen-code deployment route. No role
permission definition needs to change. The result can remain restricted rather
than site-wide FullControl.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | SCCM_Collection |
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | SCCM_ClientDevice |
| SCCM_AdminScope | SCCM_AssignRoleAndDeploy | User |

Alice's Administrative Users Modify can, when native boundaries permit it,
change her existing administrator record to assign a powerful existing role
within Servers and Production Apps. Verify actual resulting role operations,
chosen-code control, deployment authority and every target condition. Her source
record and delegation grants stay in Composition; the acquired assignment is
not drawn as a current fact before it exists.

Native Administrative Users Add is a distinct supported route in the same
consequence. It requires an existing usable Windows identity and a new SCCM
administrator entry; it does not overwrite an existing entry or create an AD
identity. Group-inherited Add can create Alice's personal SCCM entry if absent.
Keep each complete Add/Modify proof, recipient and boundary separate in the panel.

The name groups qualifying application, baseline, package/program and task-
sequence deployment mechanisms, each with complete independent evidence. Use a
collection summary only for complete qualifying coverage, including the selected
confirmed-empty deployment-authority case; otherwise retain supported individual
targets. User destinations follow their own verified user-targeted conditions.

Do not label this route ModifyRoleAndDeploy: changing administrator assignments
is different from editing a role's operations. Do not label a restricted result
AssignFullControl. Apply the existing complete-broad-summary/independent-narrow
rules when unrestricted assignment authority is separately established. A role
name or extra partial grant alone does not establish independence or FullControl.

The [saved grant tests](../research/sccm-execution-permissions.md#what-could-grant-access)
show restricted Full Administrator assignments could succeed while global grants
were denied. They do not validate this exact Production Apps deployment sequence.
The edge reference preserves that evidence limit and the needed recipient,
source grant, permission refresh and execution checks. No new lab test or
collector/schema implementation is approved by this design selection.

**Selected additional assignment consequences**

Every row starts at SCCM_AdminScope and requires its own verified native
Add/Modify, usable recipient, permitted assignment and outcome proof.

| Edge | Destinations | Traversable | Required outcome |
|---|---|---|---|
| [SCCM_AssignRoleAndHijack](../edges/SCCM_AssignRoleAndHijack.md) | SCCM_Collection, SCCM_ClientDevice, User | Yes | Chosen-code control over an established future execution |
| [SCCM_AssignRoleAndRunScript](../edges/SCCM_AssignRoleAndRunScript.md) | SCCM_Collection, SCCM_ClientDevice | Yes | Chosen-code control and execution rights with approval satisfied |
| [SCCM_AssignRoleAndRunStatusFilter](../edges/SCCM_AssignRoleAndRunStatusFilter.md) | Computer | Yes | Execution through a usable matching status event on the actual site server |
| [SCCM_AssignRoleAndRunScriptWithApproval](../edges/SCCM_AssignRoleAndRunScriptWithApproval.md) | SCCM_Collection, SCCM_ClientDevice | No | The permitted assignment supplies chosen-code control and execution rights, with another person's approval still required |

Approval-dependent information cannot reach collection members through traversal.
Each edge reference lists the individual endpoint pairs and illustrates the
required evidence. These are design selections for future implementation.

## Custom role changes

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_ModifyRole | SCCM_SecurityRole |
| Group | SCCM_ModifyRole | SCCM_SecurityRole |
| Computer | SCCM_ModifyRole | SCCM_SecurityRole |

These are candidate principal combinations requiring verified authority.
SCCM_ModifyRole is traversable to a verified editable custom role. This lets
pathfinding identify which definitions an actor can change. The path ends at
the role. Any future outgoing edge must be valid for all ways of reaching it,
including site takeover through SCCM_Controls.

The calculated consequences start at AdminScope. The four execution consequence
names and the separate non-traversable approval-dependent consequence below
are selected. Delegation obtained through role editing and exact calculation
limits still need review. Earlier ModifyRoleToExecuteAsSystemOnDemand and per-workload names are
considered naming alternatives, not selected kinds.

For every consequence, identify the editable role, observed and addable
operations, the actor's usable assignments, required boundaries, and any
reconnection or additional action. Ordinary held execution and role-editing
execution retain separate explanations.

### First-version boundary for permission changes

Evaluate each consequence from current verified authority through one
permission-changing action, either editing a role definition or changing an
administrator assignment. Verify the complete downstream result and any
required permission refresh. A refresh or resave that preserves the assignment
does not count as another permission change.

Defer routes that require both edits and assignment changes. When one of those
actions independently proves the complete consequence, keep that route with
its own evidence. The [combined-routes work item](../../.tickets/3-combined-role-assignment-routes.md)
tracks the deferred design and validation. A missing path in this release can
therefore reflect this coverage limit.

Test built-in immutable roles, an editable role held only by an unrelated
principal, an actor-held custom role, a role inherited through a verified group,
and multiple relevant boundaries. Include a negative case that would only
qualify by chaining both changes.

### Selected role-modification consequences

The owner selected consequence edges from the current AdminScope, without an
intermediate obtainable-result node. Four execution consequences are traversable
only when complete permitted role edits and usable execution routes are verified.
The fifth consequence records approval still missing and is non-traversable:

| Source kind | Selected consequence | Destination kind | Traversable |
|---|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | SCCM_Collection | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | SCCM_ClientDevice | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndDeploy | User | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | SCCM_Collection | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | SCCM_ClientDevice | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndHijack | User | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScript | SCCM_Collection | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScript | SCCM_ClientDevice | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunStatusFilter | Computer | Yes |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScriptWithApproval | SCCM_Collection | No |
| SCCM_AdminScope | SCCM_ModifyRoleAndRunScriptWithApproval | SCCM_ClientDevice | No |

- [ModifyRoleAndDeploy](../edges/SCCM_ModifyRoleAndDeploy.md) groups application,
  baseline, classic package/program and task-sequence deployment. At least one
  complete chosen-code and actor-arranged deployment route must qualify.
- [ModifyRoleAndHijack](../edges/SCCM_ModifyRoleAndHijack.md) groups existing
  deployments in those families, preserving an established future operation
  capable of running the changed component on each target.
- [ModifyRoleAndRunScript](../edges/SCCM_ModifyRoleAndRunScript.md) requires
  chosen-code control, execution authority and satisfied script-approval rules.
- [ModifyRoleAndRunStatusFilter](../edges/SCCM_ModifyRoleAndRunStatusFilter.md)
  reaches the actual executing site-server Computer, without a client collection
  prerequisite. The matching event and applicable site authority remain required.

- [ModifyRoleAndRunScriptWithApproval](../edges/SCCM_ModifyRoleAndRunScriptWithApproval.md)
  is non-traversable: an established allowed edit can supply chosen-code control
  and execution rights, with another person's approval the remaining external
  requirement. The edit is still required. Verify every other actor-controlled
  prerequisite rather than assuming role editing can supply missing evidence.

Keep [SCCM_ModifyRole](../edges/SCCM_ModifyRole.md) traversable to the definition,
including editable roles held only by unrelated administrators. Its source is
the verified principal, and its destination is the actual editable definition.
The consequence instead originates at AdminScope and describes obtainable action.

The broader deployment names mean at least one verified mechanism, not every
mechanism. Preserve separate complete routes and exact execution identities,
settings, boundaries, future events and remediation in Composition/panels. Use
collection summaries only with complete qualifying coverage, applying the
selected confirmed-empty rule to deployment authority. User destinations retain
the individually checked user-targeted conditions; raw user membership is not a
traversable execution shortcut. Do not merge independently owned source grants.

When a role edit demonstrably yields unrestricted administration, apply the
[selected distinct role-edit summary](#selected-summary-for-unrestricted-administration-obtained-through-role-editing):
suppress only individual execution consequences supported solely by that broad
proof, retaining complete evidence and independently sufficient narrow routes.

These names do not replace ordinary already-held Deploy/HijackDeployed, RunScript
or RunStatusFilter edges. Keep each route's role-edit prerequisite explicit.
The owner selected the consequence graphs in the edge references; no code or
schema edits are authorized. The approval-dependent edge is informational for
all destinations and must not permit traversal through collection membership.
Keep each actor's conditional proof correct when sharing AdminScope. Existing
RunScriptWithApproval must not falsely label obtainable rights as already held.

### Naming review: held administration, grants and role-permission edits

The owner selected the three FullControl names and all five source/destination
pairs below. All three kinds are traversable when their own complete route is
established. FullControl means unrestricted SCCM administration, including the
required operations, collections and security scopes. A restricted assignment
of a role named Full Administrator does not qualify.

| Current implementation name or pending concept | Selected design name | Meaning |
|---|---|---|
| SCCM_AllPermissions | SCCM_HasFullControl | Unrestricted SCCM authority already held. |
| SCCM_AssignAllPermissions | SCCM_AssignFullControl | Can assign unrestricted authority through a usable grant/control route. |
| Previously unnamed role-edit summary | SCCM_ModifyRoleToFullControl | Modifying operations completes unrestricted authority within already sufficient assignments. |

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_HasFullControl | SCCM_Site |
| SCCM_AdminScope | SCCM_AssignFullControl | SCCM_Site |
| Computer | SCCM_AssignFullControl | SCCM_Site |
| MSSQL_Database | SCCM_AssignFullControl | SCCM_Site |
| SCCM_AdminScope | SCCM_ModifyRoleToFullControl | SCCM_Site |

- [HasFullControl](../edges/SCCM_HasFullControl.md) uses the calculated AdminScope
  source. Do not duplicate RBAC paths as direct User/Group/Computer-to-Site edges.
- [AssignFullControl](../edges/SCCM_AssignFullControl.md) retains native
  Administrative Users Add and Modify as separate usable-recipient routes. Add
  needs an existing Windows identity/new SCCM entry; Modify needs an existing
  usable administrator record. The edge name is not one native permission.
- Its Computer source is the existing SMS Provider host route, not an arbitrary
  computer. Retain its topology assumptions and eligible non-secondary sites
  within the same hierarchy. The rename is not new exploitation evidence.
- Its MSSQL_Database source reaches only its own associated non-secondary site.
  CM_PS1 does not gain CAS coverage from a common hierarchy; preserve the
  database's confirmed/assumed confidence and exclude arbitrary/secondary DBs.
- [ModifyRoleToFullControl](../edges/SCCM_ModifyRoleToFullControl.md) changes role
  operations within already sufficient collection/scope assignments. It does
  not bundle real assignment expansion. Preserve any verified refresh or resave
  of unchanged assignments needed to use the revised permissions.

The three references contain worked cases, Composition, alternatives and source
confidence limits. Suppress only method edges supported solely by their respective
broad summary proof; retain complete evidence and independently sufficient narrow
routes. Every actor entering a shared AdminScope must qualify independently.

Keep all five selected SCCM_ModifyRoleAnd execution/approval consequence names.
The owner also selected SCCM_ModifyRole for traversable definition control.
It remains non-traversable and does not change administrator assignments.

FullAdmin could be confused with a scoped role; FullControl names the actual
administrative result. AllAccess was valid but less explicit about control.
AddAllPermissionsToRole describes the edit without proving usable coverage.
Do not introduce Edit as a synonym for native Modify. Hijack and RunStatusFilter
are outcome names with exact object Modify or Site Manage Status Filters/Read
requirements and events retained in their evidence.

Current code, schemas, fixtures, README and raw research retain their existing
names. This selects design names/endpoints, not implementation changes. Update
those dependent surfaces together when collector/schema implementation is approved.

### Lab result: role editing does not make deployment and hijack equivalent

The owner authorized a live investigation of whether ModifyRoleAndHijack could
add a path not covered by ModifyRoleAndDeploy. The
[focused package experiment](../research/2026-12-17-role-modification-deploy-versus-hijack.md)
found a concrete target-boundary difference. A fresh account started with
Security Roles Read/Modify, copied the full operation list into its own custom
role, and used its object-scope access to change an existing program deployed
outside its assigned empty collection. The changed code executed as SYSTEM.
The provider denied a new deployment to that collection and denied expanding
the actor's own assignment to it. A second fresh account assigned that collection
could create the same native deployment request.

Selected: retain distinct deployment and hijack consequences even when the
initial role-edit permission is identical, grouping deployment families under
the selected names above while preserving exact mechanisms and complete proofs.
This single package experiment does not validate every workload or prove the
absence of unrelated escalation paths. The intermediate role-change result-node
layout is retained as the considered alternative, not the selected output.

The report preserves the fresh-account controls, an initial permission-refresh
diagnostic, the unchanged-assignment refresh used in the successful repeat,
policy-delivery acceleration, evidence limitations and independent cleanup.
All 15 original role definitions match their retained baseline; no temporary
server objects, accounts, client policies or marker files remained. This is
research evidence, not a collector/schema implementation approval.

### Compare action-specific consequences with one explicit role-change step

Status: the owner selected layout A's consequence-edge approach with the four
broader names defined above. The diagrams below retain the earlier workload-
specific naming variant as a considered alternative; those ModifyRoleTo names
are not selected. Layout B's intermediate result node and generic step are not
selected. SCCM_ModifyRole reaches the editable role definition as an endpoint.

**Example**

- Alice and Bob have separate SCCM_AdminUser records. Both hold a custom
  Deployment Operator role, which initially lacks complete chosen-code
  application/package deployment permissions.
- Alice's assignment covers Servers; Bob's covers Workstations. Both use the
  Production Objects security scope. Servers contains Client1; Workstations
  contains Client2. These are SCCM role and scope assignments, not AD groups.
- Alice's assigned custom role also supplies Security Roles Modify. Assume
  verified evidence establishes that she can add the missing operations and
  use them through her own assignment, with any necessary reconnection.
- The resulting application and package actions qualify on Client1. There is
  no other grant establishing Alice's authority on Client2. No script-execution
  outcome is assumed in this example.

**Rule for both layouts:** Alice can obtain application and package deployment
on Client1 through a role edit. Neither layout may give her Bob's Workstations
boundary. The role definition can be shared; each source grant and usable
boundary stays paired with its owner. These exact identities, operation sets
and graph outputs are illustrative, not a new lab experiment.

| Layout | Source kind | Relationship | Destination kind | Traversable |
|---|---|---|---|---|
| A | SCCM_AdminScope | SCCM_ModifyRoleToDeployApplication; illustrative | SCCM_ClientDevice | Yes, proposed consequence |
| A | SCCM_AdminScope | SCCM_ModifyRoleToDeployPackage; illustrative | SCCM_ClientDevice | Yes, proposed consequence |
| B | SCCM_AdminScope | Role-change step; kind undecided | SCCM_AdminScope | Yes, proposed step |
| B | SCCM_AdminScope | SCCM_DeployApplication | SCCM_ClientDevice | Yes, after the verified step |
| B | SCCM_AdminScope | SCCM_DeployPackage | SCCM_ClientDevice | Yes, after the verified step |

#### Layout A: name the role edit in each consequence

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current authority: SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToDeployApplication: illustrative"| C1["Client1: SCCM_ClientDevice"]
    S -->|"SCCM_ModifyRoleToDeployPackage: illustrative"| C1
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The action name exposes the prerequisite in a short path. Each supported
consequence needs a separate name describing that role-edit requirement.

**Complete Composition for layout A**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current authority: SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToDeployApplication: illustrative"| C1["Client1: SCCM_ClientDevice"]
    S -->|"SCCM_ModifyRoleToDeployPackage: illustrative"| C1
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    B["Bob: User"] -->|SCCM_IsMappedTo| BU["Bob: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Alice's grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Deployment Operator: SCCM_SecurityRole; custom, editable"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> W["Workstations: SCCM_Collection"]
    GA -. "SCCM_Contains" .-> SC["Production Objects: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> SC
    A -->|SCCM_ModifyRole| R
    C -. SCCM_HasMember .-> C1
    W -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,9,11 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

#### Layout B: traverse one role-change step into its calculated result

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current authority: SCCM_AdminScope"]
    S -->|"Role-change step: kind undecided"| P["Obtainable authority after verified edit: SCCM_AdminScope"]
    P -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    P -->|SCCM_DeployPackage| C1
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The path shows the prerequisite once and reuses ordinary action names after it.
The second AdminScope describes an obtainable result of a particular verified
edit; Alice does not receive a direct HasEffectiveAccess entry claiming she
already holds those permissions. The result is calculated for Alice's usable
grants, not copied from Bob or from every holder of the shared role definition.
Do not merge results with incompatible conditions or combine outcomes of
incompatible edits into one allegedly usable post-edit result.

**Complete Composition for layout B**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current authority: SCCM_AdminScope"]
    S -->|"Role-change step: kind undecided"| P["Obtainable authority after verified edit: SCCM_AdminScope"]
    P -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    P -->|SCCM_DeployPackage| C1
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    B["Bob: User"] -->|SCCM_IsMappedTo| BU["Bob: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> GA["Alice's grant: SCCM_RoleAssignment"]
    BU -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Deployment Operator: SCCM_SecurityRole; custom, editable"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> W["Workstations: SCCM_Collection"]
    GA -. "SCCM_Contains" .-> SC["Production Objects: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> SC
    A -->|SCCM_ModifyRole| R
    C -. SCCM_HasMember .-> C1
    W -. SCCM_HasMember .-> C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 6,10,12 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend for both layouts:

- Solid arrows are traversable; green highlights Alice's selected paths.
- Dotted arrows are informational grant and membership evidence.
- Blue identifies Alice's source grant associations to review for remediation.
- Red in the rejected layout below marks an invalid connection.
- A descriptive generic step or illustrative action name does not register a kind.

Unmodeled supporting facts for both layouts:

- The observed custom role supplies Alice's editing permission and the required
  operations can be added to its definition. Existing boundaries do not vanish.
- The changed permission combination and actual object scopes, collection
  coverage, chosen code, content availability and execution event qualify the
  two actions on Client1. Membership alone does not establish execution.
- Any refresh/reconnection needed to use revised permissions is part of the
  step. Role editing does not provide Bob's identity or expand Alice's grant.

**Remediation:** remove or restrict Alice's actual role-edit permission, her
usable assignment or a necessary boundary. Review shared-role effects on Bob
and independent surviving routes before concluding access is gone. Changing a
shared role definition can affect Bob without giving Alice his assignments.

#### Rejected layout: traverse the shared role and all holders' boundaries

```mermaid
flowchart LR
    A["Alice: User"] -->|"SCCM_ModifyRole"| R["Shared Deployment Operator: SCCM_SecurityRole"]
    R -->|"Use Bob's Workstations boundary: rejected"| C2["Client2: SCCM_ClientDevice"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

Alice really holds the role through Servers, so filtering editing edges to roles
the editor holds would retain this entry. It still cannot justify Bob's
Workstations boundary. A shared role with no outgoing route avoids that leak
but supplies no continuation. A role-only destination would work only if every
reachable consequence were justified for every incoming actor; it cannot
represent different holders' boundaries by treating them as one shared result.
Retain paths to editable roles even when the editor does not hold the role.

| Consideration | A: action-specific consequence | B: explicit role-change step |
|---|---|---|
| Role-edit prerequisite | In each consequence's name | One visible intermediate action |
| Action names | A separate role-change variant for each supported consequence | Reuses ordinary names after the step |
| Boundary safety | Calculate each consequence from Alice's usable grants | Calculate the post-edit result from Alice's usable grants |
| Additional state | No post-edit result node needed for this route | Distinguish current from obtainable authority |
| Further edits | Sequence retained in consequence evidence | Could expose steps, but supported sequences need explicit rules |
| Owner selection | Consequence-edge approach selected with four broader names; the earlier per-workload spelling below is not selected | Considered alternative; not selected |

**Evidence and required checks:** Microsoft documents Security Roles Modify as
editing accessible custom roles, including roles the editor does not hold;
[built-in roles cannot be modified](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/deploy/configure/configure-role-based-administration).
The [saved role-edit experiment](../research/sccm-execution-permissions.md#role-modification-can-reach-the-site-despite-an-empty-collection)
proved escalation to a site action through an actor-held custom role. It did not
validate these exact application/package grants, the shared-role graph or either
proposed rendering. Test unrelated holders, different boundaries, group-inherited
roles, current versus obtainable entries, incompatible edits and repeated steps.
Layout B also requires checks that current-result sharing does not let another
actor inherit Alice's edit step. Verify support for each route in each run.
Neither layout is approved for implementation or schema changes by this comparison.

## Sharing calculated access

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Group | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Computer | SCCM_HasEffectiveAccess | SCCM_AdminScope |

These are the selected AD entry combinations. Actual authority must be
established for the particular principal. Supported local identities need their
own reviewed combinations.

**Selected sharing rule:** actors may share an SCCM_AdminScope only when their
complete calculated capability sets match within the correct hierarchy. Compare
actions, targets, execution rights, timing and material prerequisites, including
any actor-dependent conditions. Keep informational outgoing claims actor-correct
as well as traversable actions. Matching role names, collections, scopes or only
some outgoing actions is insufficient. Do not share an overlapping subset of
otherwise different complete results in this initial design.

Keep each actor's proof paired with the result even where different assignments
independently establish equivalent access. Do not require identical native
assignments merely because a result is shared. Sharing a calculated result does
not merge independently owned RoleAssignment nodes or let either actor use the
other's proof. The [effective-access reference](../edges/SCCM_HasEffectiveAccess.md#case-actors-share-an-identical-complete-result)
shows equal results, separate evidence and the rejected unequal-result case.

An independently sufficient group can supply its own entry. Cross-group
combinations belong to the verified actor. Check conditions that depend on the
individual person, including script-author restrictions, before assigning a
uniform group capability.

**Selected snapshot behavior:** each run calculates the result from that run's
evidence. After a verified permission change, the new snapshot may put actors
on different AdminScopes. Each actor's entry and outgoing claims must be
supported in that run. Incomplete reads leave affected coverage unknown.
See the [changed-permission case](../edges/SCCM_HasEffectiveAccess.md#case-an-actors-permissions-change-after-sharing).

Reproducible IDs remain a collector requirement. Merging snapshots, removing
older relationships and presenting historical access in BloodHound are
outside collector scope.

Compare the graph with independently specified expected actor/action/target
results, including identity, timing, and prerequisites. Do not derive the
expectations from the output being checked. Measure supporting evidence as well
as attack edges.

The [standalone AdminScope decision](2026-12-29-sccm-adminscope-per-principal.md)
records why the design shares identical complete results instead of creating a
separate scope for every principal. Actor-specific Composition still needs
verification in BloodHound.

### Selected summary for unrestricted administration obtained through role editing

The owner selected one distinct traversable summary when a verified permitted
role-permission edit demonstrably yields unrestricted SCCM administration and
the necessary collection and object-scope coverage is already assigned. The
summary does not include widening administrator assignments. The source is
the current AdminScope and the destination is each SCCM_Site for which that
obtainable authority is established. The selected name is
[SCCM_ModifyRoleToFullControl](../edges/SCCM_ModifyRoleToFullControl.md).
Its collector implementation and schema remain unapproved and unimplemented.

| Source kind | Relationship | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_ModifyRoleToFullControl | SCCM_Site |

**Locked meaning:** edit only the custom role's permitted operations; the actor
already has the necessary collection and security-scope assignment boundaries.
Refreshing access or resaving an unchanged assignment may be a verified required
step, but granting additional roles, collections or scopes is not bundled into
this summary. A route that needs assignment expansion must prove the separate
administrative-user grant/change and its actual permitted boundaries. Do not
infer that authority merely from the ability to edit a role definition.

**Terminology:** SCCM_HasFullControl describes unrestricted authority already
held. SCCM_AssignFullControl describes authority to grant unrestricted
administration to an identity the actor can use, including the required role,
collection and scope assignments. SCCM_ModifyRole describes editing
role permissions; it does not itself change who holds a role or their boundaries.
The role-edit summary describes completing unrestricted authority by changing
operations within already sufficient assignment boundaries.

**Example**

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

**Selected paths**

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    S -->|SCCM_ModifyRoleAndDeploy| C["Workstations: SCCM_Collection; independent narrow route"]
    S -->|SCCM_ModifyRoleAndDeploy| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_ModifyRoleAndDeploy| C2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Complete Composition**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    S -->|SCCM_ModifyRoleAndDeploy| C["Workstations: SCCM_Collection; independent narrow route"]
    S -->|SCCM_ModifyRoleAndDeploy| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_ModifyRoleAndDeploy| C2["Client2: SCCM_ClientDevice"]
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
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2
    linkStyle 0,1,2,3,4 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 6,9,10,11 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight selected calculated paths.
- Dotted arrows show source grants, grant components, and membership for Composition.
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

#### Considered alternative: retain every method solely backed by the broad grant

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

#### Rejected alternative: use the ordinary already-held AllPermissions edge

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; required role edit not performed"] -->|"SCCM_HasFullControl: rejected already-held meaning"| SITE["PS1: SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

This loses the required role edit and misstates current authority. Keep the
ordinary summary for unrestricted administration actually held. If a separate
current grant independently establishes it, preserve that ordinary route with
its own proof.

#### Rejected alternative: remove independently supported narrow paths

```mermaid
flowchart LR
    S["Current SCCM_AdminScope"] -->|"SCCM_ModifyRoleToFullControl"| SITE["PS1: SCCM_Site"]
    N["Missing result: narrow deployment still survives broad-grant removal. Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

Hiding the independent route makes broad-grant removal look like complete
remediation. Decide independence from complete proof, not merely a different
role name or an extra partial assignment.

**Before implementation:** establish actual unrestricted operations after the
allowed edit and verify the necessary assignment boundaries already exist before
it; root names and copied full operation lists are not enough. Verify a route
requiring new collection/scope assignments does not qualify for this summary.
Any unchanged-assignment refresh must preserve the original boundaries. Check broad-only, narrow-only, broad-plus-independent-narrow,
partial combinations requiring the broad grant, alternative broad proofs and
restricted roles named Full Administrator. Preserve correct shared AdminScope
entries and omit unsupported summaries in the new snapshot.

Apply the same verified site/collection traversal limits as the ordinary
[site summary](#selected-site-summary-for-unrestricted-administrators). Unrestricted
administration does not establish every existing future run, script approval or
execution identity. Suppress only complete individual execution edges supported
solely by the summarized broad proof. Informational approval-dependent findings
remain subject to their own eligibility; this execution-summary decision does
not automatically discard them. The name is selected; source fields, panel format, traversal and schema remain
unimplemented. No new live experiment is claimed by this selection.

### Selected site summary for unrestricted administrators

**Agreed decision:** summarize verified unrestricted administration through
SCCM_HasFullControl to each appropriate SCCM_Site. Omit the individual deployment,
hijack and other method edges supported only by that same broad grant. Retain
their explanations, checked conditions and supporting assignments as evidence.
This selection changes the proposed output; it does not authorize implementation.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_HasFullControl | SCCM_Site |

```mermaid
flowchart LR
    actor["Alice: AD User"] -->|SCCM_HasEffectiveAccess| scope[SCCM_AdminScope]
    scope -->|SCCM_HasFullControl| site["SCCM_Site: PS1"]
```

Keep separately granted restricted routes visible when they would remain after
removing the broad grant. For example, Alice also independently holds application
authoring and deployment authority on Workstations. Keep that qualified
SCCM_DeployApplication route alongside the site summary, with its own evidence.
Do not count permissions supplied by the broad grant when deciding whether the
restricted route survives. Otherwise removing Full Administrator would appear
to fix access that another assignment still permits.

Composition shows the actual assignment that grants Full Administrator, its All
security scope, and both global collection roots. Verify unrestricted operations
and coverage before drawing the site-level action.

```mermaid
flowchart LR
    actor["Alice: AD User"] -->|SCCM_IsMappedTo| admin[SCCM_AdminUser]
    admin -. SCCM_HasAssignment .-> grant["Full Administrator grant: SCCM_RoleAssignment"]
    grant -. SCCM_Contains .-> role["Full Administrator: SCCM_SecurityRole"]
    grant -. SCCM_Contains .-> all["All: SCCM_SecurityScope"]
    grant -. SCCM_Contains .-> systems["All Systems: SCCM_Collection"]
    grant -. SCCM_Contains .-> users["All Users and User Groups: SCCM_Collection"]
    linkStyle 1 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Keep each independent restricted route's supporting assignments separate from
this broad assignment. Inherited authority additionally needs the verified
membership chain. Custom permission combinations must establish the same
unrestricted authority through the same calculation before receiving a summary.

Collection summaries describe collection authority. Member reachability requires
separately verified action edges. Equivalent actors may still share their
calculated scope to reduce repeated output.

Repeating every qualifying method remains a valid but larger alternative. The
owner chose the site summary to simplify the graph. Suppressing every restricted
route held by the same actor was rejected because it hides independent access
and obscures remediation.

Implementation must verify these boundaries:

- Restricted Full Administrator assignments do not receive an unrestricted
  summary. Require the actual operations, object scopes and collection coverage.
- Summarize only sites for which authority is established. A common hierarchy
  label alone cannot widen coverage.
- Removing the broad assignment leaves independently supported restricted
  routes, including complete combinations inherited through groups. A group
  cannot acquire a member's private additional permissions through sharing.
- Retained method evidence still applies every route check. AllPermissions does
  not establish that an application has a scheduled future run. Missing schedules
  cannot become qualifying HijackDeployed evidence or whole-collection access.
- Site and collection traversal must preserve justified reachability without
  turning raw user membership into execution as that user. User execution still
  needs its own established conditions.
- Validate expected capabilities against the summarized paths and retained
  evidence. Update findings and saved searches: absence of a DeployApplication
  edge alone does not prove that a summarized administrator lacks that ability.
- After a grant change, verify the new snapshot contains only the summaries
  and routes supported by its own evidence.

Exact sharing, evidence fields and traversal rules remain under review. The
approved summary does not settle those implementation choices.

## Identity time and accepted assumptions

### Windows identity and supporting relationships

Microsoft documents domain users and domain security groups for console-based
administration. This does not establish whether another provider/authentication
route accepts a local account or a computer account.
[Microsoft administrator configuration](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/deploy/configure/configure-role-based-administration)

Retain the requirement to account for verified local authority. Separate
host-control consequences from direct SCCM RBAC assignments, and mark each
unverified direct-assignment route as unassessed until its authentication and
authorization are established. Native BloodHound identity support alone proves
neither.

| Supporting relationship | Required treatment |
|---|---|
| SCCM_HasAssignment | Keep informational. Link each SCCM administrator record to its own source grants. |
| SCCM_Contains | Keep informational from a role assignment to the role, collections, and scopes that make up that grant. |
| SCCM_IsMappedTo | Retain traversal from verified Windows principals to their SCCM administrator records. Keep the mapping visible in Composition and keep calculated access anchored to the acting principal. |
| MemberOf | Preserve verified AD security membership chains and the actual principal types. Do not guess absent nesting or combine unrelated people. |
| MemberOfLocalGroup | Retain native informational membership; calculate qualifying SCCM entries rather than expecting this edge to carry traversal. |
| LocalToComputer | Preserve native ownership meaning and identity conventions; ownership does not establish SCCM administration. |
| AdminTo | Represent separately established host control and its separately justified SCCM consequences. |
| SCCM_SameHostAs | Require verified client/AD correlation. Missing correlation suppresses this link, not an otherwise supported SCCM client execution route. |

Test reused names, conflicting or reinstalled client records, different
same-name local accounts, built-in local group IDs reused across hosts, domain
controllers, nested/cyclic group data, and missing memberships. An account that
fails AD resolution is not automatically local.

**Selected traversal:** retain all three ClientDevice-to-User associations as
traversable. With sufficient control of the host, an observed or likely user
sign-in provides a potential route to user credentials or usable session
material. Preserve the observation and its limits in Composition. Current User
records the reported current logon. Primary User records device affinity as a
signal of likely use. AD Last Logon User records a past logon as a signal of
possible return. The last two express conditional reachability. The edge alone
does not establish a live session or successful credential recovery.

This host-to-user path is separate from direct SCCM user-targeted execution.
Direct execution still requires its own verified recipient, activity and
execution conditions. A path entering the client must establish sufficient
host control to justify following the credential or session route. See the
[primary user](../edges/SCCM_HasPrimaryUser.md),
[current user](../edges/SCCM_HasCurrentUser.md) and
[AD last-logon user](../edges/SCCM_HasADLastLogonUser.md) references.

### Activity timestamps and user execution

Specify the saved collection snapshot timestamp, normalize understood timestamps
to UTC, and preserve the original activity and observation evidence. The
recommended eligibility comparison is an age from zero through seven days,
inclusive. Missing, invalid, or future-dated activity does not establish this
conditional route unless a specific clock-tolerance rule is separately agreed.
Reprocessing uses the saved snapshot time, not the current time.

LastConsoleUse is console logoff-related activity and depends on client auditing;
it is not a live-session test.
[Microsoft field definition](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/client-classes/sms_systemconsoleuser-client-wmi-class)

Test both sides of the seven-day boundary, exact equality, timezone offsets,
future/invalid timestamps, fresh inventory of old activity, and mismatched
user/client/deployment evidence.

For device-targeted user execution, an unknown recipient AD identity is distinct
from an unknown usable session condition. Define the positive evidence or
accepted assumption needed for that condition without silently extending the
seven-day user-targeted rule to all device routes.

### Unknown conditions and accepted assumptions

**Selected rule for incomplete reads.** Evaluate each route against the evidence
it needs. Keep independently proven routes and report the collection gap. If
the missing data is required for a route, withhold that route from the current
result and mark its coverage unknown. Keep confirmed absence and unknown
coverage distinct.

For example, Alice's grants, target and execution conditions establish
SCCM_DeployApplication to Servers. A failed deployment-history read leaves
future hijack coverage unknown. Keep the deployment edge and report which
history read failed and which hijack coverage it affects. Missing history
supplies neither a verified future run nor evidence that no future run exists.
If the missing read also prevents proving deployment, withhold that result too.

Validate a complete read, an incomplete read with an independently verified
route, an incomplete read that affects a required condition, and a complete
read that confirms absence. Verify that missing coverage is visible alongside
the results. Each run emits a point-in-time assessment. Historical labels,
carrying forward old evidence and reconciling relationships already in
BloodHound are outside this collector design.


For each route, list what must be observed and what the owner has explicitly
agreed may be assumed. A required condition that is unknown cannot silently
become true. Preserve other independently sufficient routes and explain the
withheld result.

The accepted local-escalation, future-sign-in, and Add-only identity conventions
do not automatically authorize assumptions about missing approval, delivery, or
execution requirements. Label the initial execution rights accurately. A path
to an AD User does not claim password recovery; the usable onward authority
and any limits of the execution token need an explicit explanation.

## Documentation and implementation readiness

### Simplify the maintained design

Consolidate repeated explanations of AdminScope, paired assignments, and safe
collection coverage. Retain the considered alternatives with their reasons,
linked from the relevant decision rather than retelling the discussion.

Use this outline for the completed design:

1. Selected rules and clearly marked unresolved choices.
2. One exact node/edge table with IDs, endpoints, traversal, and evidence fields.
3. One route table with required actions, source fields, future mechanisms, and
   demonstrated/unsupported/unassessed status.
4. A complete document per affected edge, following the
   [edge documentation standard](../../.agents/standards/edge-documentation.md).
5. Acceptance cases with exact expected and forbidden paths.
6. Linked research and considered alternatives.

The per-edge documents remain required; this review agenda is not their
replacement. Keep proposed kinds out of the README's implemented edge reference.
The [per-edge reference inventory](../edges/README.md) covers the selected
permission edges and retained collector relationships. Each of the four direct
HijackDeployed actions has an individual reference. The inventory distinguishes
current output, selected future design and pending policy decisions.
Remaining route verification, source reads, evidence and schema are under review;
these documents do not complete the required documentation of all final emitted
kinds.

### Selected security scope nodes

The owner selected informational SCCM_SecurityScope nodes for Composition so users
can identify remediation points at a glance. Supporting scope relationships are
non-traversable. Selected layout B uses SCCM_HasAssignment for grant ownership
and SCCM_Contains for grant components, including security scopes. Source
verification, rendered display and final schema remain for review.
This selection replaces the earlier recommendation to defer scope nodes.

Show the named scope together with the exact granting role, administrative user
and collection restrictions. Preserve their original assignment pairing; separate
unqualified role and scope links cannot explain which grant must change. Keep
supporting scope relationships non-traversable and calculate execution/delegation
through AdminScope as selected.

Highlight the source assignment or scope association to remove or restrict,
including the particular role it affects. For example, Alice's Application Author
assignment over Production Apps may be removable while her deployment assignment
over Servers remains. Do not imply that deleting the shared Production Apps scope
is the ordinary targeted remediation. Microsoft's
[role-specific assignment procedure](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/deploy/configure/configure-role-based-administration#for-option-associate-assigned-security-roles-with-specific-security-scopes-and-collections)
describes editing the scopes and collections associated with a particular role.

Retain every independently sufficient alternative. Removing one scope association
does not remove an execution path if another applicable scope, an All-scope grant,
another role or inherited assignment still supplies the required permission.
The scope node by itself does not prove object membership or complete authority.
Keep the qualifying object and its scope evidence in the explanation while
object-to-scope graph relationships remain unapproved.

Paired scope IDs/names alone remain a valid smaller alternative for permission
calculation, but were not selected because they do not meet the visual-remediation
goal as directly.
Verify the selected supporting relationships, source coverage, graph cost and the actual
Composition rendering before implementation. This is a selected design change,
not approval to edit code or schemas.

### Selected role assignment nodes

**Selected design: layout B.** SCCM_RoleAssignment is informational evidence of
one source grant: its role and its assigned collections and security scopes kept
together. SCCM_AdminScope represents the acting principal's calculated effective
permissions across all applicable SCCM_AdminUser records and their grants,
including group-backed records reached through verified membership.

For an AD User, combine only direct and inherited grants that actually apply to
that user; an individual SCCM_AdminUser record for the user need not exist.
The independently sufficient Group and verified Computer entry cases remain
as previously selected. A group must not receive a member's private additional
grants. The [SCCM_HasEffectiveAccess reference](../edges/SCCM_HasEffectiveAccess.md)
shows those entry cases and the combined group example.

| Selected node | Meaning and limits |
|---|---|
| SCCM_RoleAssignment | Each source grant's role, assigned collections and assigned security scopes together; informational evidence, not calculated attack capability. |
| SCCM_AdminScope | Effective permissions calculated for the acting principal from all applicable administrator records, including group-backed records. |

The identity and grouping of RoleAssignment nodes must follow verified source
assignment records. Do not invent a native assignment ID or merge distinct source
grants merely because their role names match. Supporting names and endpoints
are selected below; source verification and final schema remain for review. This design selection does
not authorize code or schema edits.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations belonging to different administrator records
remain separate assignments. They may reference the same Role, Collection and
SecurityScope nodes. Multiple calculated AdminScopes may use the same original
group-backed grant as evidence; do not copy it for each inheriting user.

Assignment identity must include its owning SCCM_AdminUser. Sharing a node across
owners was rejected because independently removable grants would appear to share
one remediation point. See the [ownership example and rejected alternative](../edges/SCCM_HasEffectiveAccess.md#assignment-ownership).
Exact source fields and repeated records under one owner still need verification.

#### Selected supporting relationships

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminUser | SCCM_HasAssignment | SCCM_RoleAssignment |
| SCCM_RoleAssignment | SCCM_Contains | SCCM_SecurityRole |
| SCCM_RoleAssignment | SCCM_Contains | SCCM_Collection |
| SCCM_RoleAssignment | SCCM_Contains | SCCM_SecurityScope |

Retire `SCCM_IsAssigned` from the new graph when these relationships land.
The older direct links from `SCCM_AdminUser` to the role or collection are
replaced by one node per verified source grant and its component links. Use
those nodes in Composition and update queries and saved searches that rely on
the old links. The current collector still emits `SCCM_IsAssigned`.

All four combinations are informational and non-traversable. HasAssignment
identifies the owning source administrator record. Contains means references
this component of the source grant: shared roles, collections and scopes are
not owned by the assignment and are not deleted when the grant is removed.
It does not itself establish permission, execution or how multiple boundaries
combine. Preserve the actual grouped source records and calculate access using
the verified SCCM rules; missing component evidence is not unlimited authority.

The separate HasRole and AppliesTo/IsLimitedTo names were considered but not
selected. Contains consistently describes the bundle; destination types identify
the components without encoding an incomplete permission-evaluation rule in the
edge name. See [HasAssignment](../edges/SCCM_HasAssignment.md) and
[Contains](../edges/SCCM_Contains.md) for examples, alternatives and checks.
The schema and collector remain unchanged.

**Selected split for site control.** Use traversable `SCCM_Controls` for the
existing paths from `SCCM_Site` to its collections, security roles, and SCCM
administrator records. `SCCM_HasFullControl` can reach the site, and `SCCM_Controls`
continues the path to those SCCM objects. Keep `SCCM_Contains` informational for
the three assignment components listed above. The collector sets traversal by
edge kind, and each kind now has one intended behavior. A path to a member
device or a mapped AD identity requires its own verified relationship. See
[SCCM_Controls](../edges/SCCM_Controls.md) for Composition and the coverage rule.
The current collector still emits site `SCCM_Contains` pending implementation.

**Considered alternative, not selected: assignment details on relationships.**
The smaller layout A can preserve the same facts on role/collection relationships
and the scope's supporting connection. It was not selected because B keeps each
source grant's boundaries visibly together. In either layout, ordinary traversal
through two source grants cannot require both permissions; the calculation
establishes the combined effective permissions before the action is emitted.

#### Comparison: the same complete Composition in both layouts

**Example**

- Alice directly holds SCCM Application Author and Application Deployment Manager.
  Both grants cover the Production Apps security scope and Servers device collection;
  these are SCCM roles, not AD groups.
- Grant A is her authoring assignment; grant B is her deployment assignment.
  A and B are illustrative labels, not collected native assignment IDs.
- Servers contains Client1 and Client2. Assume the full permissions, chosen-code
  control, usable deployment and SYSTEM execution conditions qualify on both.
- No independent grant or existing-deployment route completes this example.
  Neither client has an assumed verified AD Computer match.

**Rule:** both layouts show exactly the same calculated capability: Alice enters
SCCM_AdminScope and can arrange application execution on both clients. Composition
also exposes her SCCM administrator record and the two contributing grants.
The calculation combines the required permissions; the supporting picture does
not perform that combination.

These are design illustrations, not screenshots of implemented Composition.
The names and permissions have linked research in this design, but this exact
role combination and graph output still need validation. The comparison changes
only how assignments are shown. The owner selected layout B and its
SCCM_RoleAssignment nodes with SCCM_HasAssignment and SCCM_Contains support.

**Layout A: assignment details on the older relationships; rejected**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Calculated capabilities: SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection"]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_IsAssigned<br/>A: Production Apps; Servers" .-> R1["Application Author: SCCM_SecurityRole"]
    AU -. "SCCM_IsAssigned<br/>B: Production Apps; Servers" .-> R2["Application Deployment Manager: SCCM_SecurityRole"]
    AU -. "Scope support A + B<br/>kind pending" .-> SC["Production Apps: SCCM_SecurityScope"]
    AU -. "SCCM_IsAssigned<br/>A + B" .-> C
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,6,7,8 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

A and B on the role relationships identify each grant's own scope and collection.
The shared scope and collection connections retain support from both grants.
Removing or restricting A or B is visible on its role-assignment relationship;
the viewer must correlate those labels with the scope and collection support.

**Layout B: separate informational assignment nodes; selected**

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Calculated capabilities: SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection"]
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| AU["Alice: SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G1["Author grant A: SCCM_RoleAssignment<br/>selected node kind"]
    AU -. "SCCM_HasAssignment" .-> G2["Deployment grant B: SCCM_RoleAssignment<br/>selected node kind"]
    G1 -. "SCCM_Contains" .-> R1["Application Author: SCCM_SecurityRole"]
    G2 -. "SCCM_Contains" .-> R2["Application Deployment Manager: SCCM_SecurityRole"]
    G1 -. "SCCM_Contains" .-> SC["Production Apps: SCCM_SecurityScope"]
    G2 -. "SCCM_Contains" .-> SC
    G1 -. "SCCM_Contains" .-> C
    G2 -. "SCCM_Contains" .-> C
    C -. SCCM_HasMember .-> C1
    C -. SCCM_HasMember .-> C2
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 5,6,9,10,11,12 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

The selected assignment nodes group the same facts into two visible grants.
Each has its own role, scope and collection connections. The extra nodes do not
replace SCCM_AdminScope, supply missing permissions or become attack-path steps.
Supporting names/endpoints are selected; source assignment identity/grouping and
final schema verification remain pending.

Legend for both layouts:

- Solid green arrows are the identical selected attack path.
- The solid black SCCM_IsMappedTo connection is supporting identity mapping,
  not a required attack-path entry through SCCM_AdminUser.
- Dotted arrows are informational support.
- Blue marks source assignments or associations to review for remediation.
- Kind pending appears only in the unselected layout A; its direct scope support is hypothetical.
- SCCM_RoleAssignment and SCCM_SecurityScope are selected node kinds.

Unmodeled supporting facts:

- The same actor controls chosen code through grant A and can arrange deployment
  through grant B, with the correct object scopes and collection boundaries.
- Both clients satisfy the application's delivery, SYSTEM identity and usable
  execution-event conditions.
- Application/deployment details remain evidence, not extra graph nodes.

**Remediation:** remove or restrict a contributing grant or its relevant
association in SCCM. Check independent alternatives and retained deployments
before claiming execution access is removed. Built-in roles require assignment
changes or replacement rather than editing their fixed permission definitions.

| Comparison | Layout A | Layout B |
|---|---|---|
| Calculated attack path and AdminScope | Identical | Identical |
| Source role assignment | Relationship and its own labels/properties | Separate selected node |
| Following one grant's role, scopes and collections | Correlate the matching grant labels or inspect properties | Follow that assignment node's informational connections |
| Additional kinds and graph detail | Fewer; supporting scope relationship still needs definition | Adds SCCM_RoleAssignment and its supporting connections |
| Decision | Considered; not selected | Selected design; exact schema and implementation remain pending |

Both can represent the same evidence correctly. Layout B is selected because
its source grants stay visibly together. Verify actual rendering, relationship
labels and handling of multiple assignments/scopes before implementation; these
diagrams do not prove what the BloodHound panel will display.


### Required verification before implementation approval

Resolve the owner choices, identify exact supported source fields and routes,
and approve the concrete graph specification. Verify technical questions without
turning them into new owner policy questions. Keep collector, schema, shared
repository, and lab-write approval boundaries explicit.

The finished implementation will need checks for each supported route and its
important negative cases, grouped evidence and rendering, shared scopes with
different conditions, incomplete/conflicting provider reads, notification
dependencies, and output after a confirmed grant removal in a new snapshot.

Use fixed cached collection inputs for preprocessing/conversion comparisons and
independent expected capabilities for correctness. Saved permission experiments
establish SCCM behavior within their recorded limits; they do not validate the
future calculation or replace new graph/import checks.

## Review evidence and scope

This draft records the design review and adds no runtime dependency, collector
behavior, schema registration, or shared-library change. No live lab actions or
automated collector tests were performed for the review.

Relevant existing material:

- [Existing permission-edge design](2026-11-20-sccm-permission-edges.md).
- [Permission and role-editing experiments](../research/sccm-execution-permissions.md).
- [Completed-deployment execution mechanisms](../research/sccm-execution-triggers.md).
- [User deployment and placement evidence](../research/sccm-user-targeted-deployments.md).
- [Earlier role-path traversal decision](../role-account-traversability.md).
- [Paired role assignments](../../src/openhound_sccm/role_assignments.py).
- [Current edge calculation and evidence merging](../../src/openhound_sccm/transforms.py).
- [Current graph property classes](../../src/openhound_sccm/graph.py).
- [Current traversal emission](../../src/openhound_sccm/models/graph_edge.py).

As choices are agreed, update their current decision text and reconcile affected
sections of the original design. Preserve useful alternatives and their reasons.
Do not let this discussion draft and the selected design become competing
implementation instructions.
