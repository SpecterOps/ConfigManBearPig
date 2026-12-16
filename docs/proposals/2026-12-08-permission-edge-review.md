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
uses a site-level SCCM_AllPermissions summary; separately granted restricted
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
  SCCM_RunScriptWithApproval for approval-dependent information. Its exact
  eligibility boundary is being clarified. The status-filter name remains under
  review. The selected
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
- Preserve role-specific explanations and remediation, including removal of a
  built-in role assignment when its individual permissions cannot be changed.
- Use explicit execution and delegation relationships for attack paths instead
  of the seven role-named shortcuts. Keep the role information in the supporting
  SCCM_IsAssigned relationships. SCCM_AllPermissions retains its separate meaning
  of administration already held.
- Summarize verified unrestricted administration with SCCM_AllPermissions from
  AdminScope to the affected sites. Omit individual methods supported only by
  that broad grant, retaining their explanations and checks as evidence. Keep
  independently granted restricted routes that survive removal of the broad
  grant. A Full Administrator role name alone does not qualify.
- Keep held administration, delegation, and role-change consequences distinct.

## Discussion order and coverage

Discuss one subject at a time and refine its section before moving on. A pending
technical fact should be answered from code, authoritative documentation, or an
appropriately scheduled lab check rather than asking the owner to guess it.

| Subject | Priority | Decision status |
|---|---|---|
| [Role-named attack paths](#role-named-attack-paths) | High | Agreed: explicit actions carry attack paths; assignments preserve role names and remediation |
| [Evidence that stays paired](#evidence-that-stays-paired) | High | Partly agreed: one edge with separate explanations for independent application routes; exact evidence format, grouping details and rendered display verification pending |
| [Execution categories and route checks](#execution-categories-and-route-checks) | High | Partly agreed: four Deploy/HijackDeployed families; RunScript selected; separate non-traversable RunScriptWithApproval selected with eligibility under clarification; RunStatusFilter name pending; unassessed surfaces tracked in con-8d07 |
| [Collection membership in attack paths](#collection-membership-in-attack-paths) | High | Pending exact traversal and completeness rules |
| [Held and grantable administration](#held-and-grantable-administration) | High | Pending exact grant and coverage checks |
| [Custom role changes](#custom-role-changes) | High | Pending consequence names and calculation boundaries |
| [Sharing calculated access](#sharing-calculated-access) | Medium | Partly agreed: site summary for verified unrestricted administration; exact sharing and identity rules pending |
| [Identity time and accepted assumptions](#identity-time-and-accepted-assumptions) | Medium | Pending input and failure rules |
| [Documentation and implementation readiness](#documentation-and-implementation-readiness) | Medium | Pending document structure and scope-node choice |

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

Preserve the role information through SCCM_IsAssigned and the actual supporting
records. Do not retain a traversable role-named shortcut alongside the qualified
action. The current collector still emits the older relationships; implementation
and the final schema changes require separate authorization.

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

**Composition:** the SCCM record preserves Alice's paired role, scope, and
collection assignment. Application, deployment, and evaluation facts remain
annotations.

~~~mermaid
flowchart LR
    Alice["Alice: User"] -->|"SCCM_HasEffectiveAccess"| Access["Calculated access: SCCM_AdminScope"]
    Access -->|"SCCM_HijackDeployedApplication"| Client1["Client1: SCCM_ClientDevice"]
    Client1 -->|"SCCM_SameHostAs"| AD1["Client1: Computer"]
    Alice -->|"SCCM_IsMappedTo"| Record["Alice: SCCM_AdminUser"]
    Record -.->|"SCCM_IsAssigned: Production Apps; Servers"| Author["Application Author: SCCM_SecurityRole"]
    Record -.->|"SCCM_IsAssigned"| Servers["Servers: SCCM_Collection"]
    Servers -->|"SCCM_HasMember"| Client1
    Servers -->|"SCCM_HasMember"| Client2["Client2: SCCM_ClientDevice"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4 stroke:#1565c0,color:#1565c0,stroke-width:3px
~~~

Legend:

- Solid arrows are traversable in the illustrated proposed layout.
- Dotted arrows are informational.
- Green highlights the selected attack path.
- Blue identifies the role assignment that can be removed to break this route.
- Membership is traversable here; Alice cannot enter Servers through her
  informational assignment.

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
Exact storage fields, display rendering and grouping of alternative permission
proofs for a single application remain to be specified.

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

Remove the final qualifying route and verify that a later import withdraws the
unsupported edge rather than leaving an old path. Include a negative case where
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
| Configuration baseline | SCCM_DeployBaseline | SCCM_HijackDeployedBaseline |
| Classic package/program | SCCM_DeployPackage | SCCM_HijackDeployedPackage |
| Task sequence | SCCM_DeployTaskSequence | SCCM_HijackDeployedTaskSequence |

Deploy requires chosen-code control and authority to arrange a usable deployment.
Creating a new object is not mandatory when changing and deploying an existing
one is sufficient. HijackDeployed requires chosen-code control through an
existing deployed object and an established scheduled future operation capable
of executing that changed code on the target. Neither a historical deployment
nor permission to deploy fixed prepared code is sufficient.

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
SCCM_RunScriptWithApproval names. The status-filter name still needs review;
do not force these methods into Deploy or HijackDeployed.

| Mechanism | Place in the design | Evidence and remaining boundary |
|---|---|---|
| Application executable content | DeployApplication / HijackDeployedApplication | Installation-command and detection-code routes have saved lab evidence. Uninstall and repair commands belong to this family conceptually, but need their own usable-event and permission checks; the saved tests do not prove every application component. |
| Configuration-item discovery or remediation in a baseline | DeployBaseline / HijackDeployedBaseline | Changed discovery execution was demonstrated with remediation disabled. Verify the deployed baseline references the changed item revision and that the specific discovery/remediation script will execute. |
| Classic package program | DeployPackage / HijackDeployedPackage | Saved command-change, repeating-deployment and rescheduling cases apply. A software-update deployment package is a different object; its name does not make it covered here. |
| Task-sequence executable step | DeployTaskSequence / HijackDeployedTaskSequence | Saved command-step execution applies. Check the changed step is enabled, reachable under its conditions and executed with the established identity. |
| Run Scripts | SCCM_RunScript; separate non-traversable SCCM_RunScriptWithApproval | The complete execution action requires code control, valid approval and target authority. The approval-dependent kind is informational; its exact eligibility boundary is under clarification. Running a fixed approved script alone does not establish arbitrary code execution. |
| Status-filter command | Separate site-server-execution action, name pending | Check site-object permissions, command control and a usable matching status event. Reach the actual site-server Computer; no SCCM client or device deployment is required. |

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

The owner selected SCCM_RunScript for complete execution and requested a separate
non-traversable SCCM_RunScriptWithApproval edge. The exact eligibility of that
informational edge is being clarified: the recommended interpretation requires
chosen-code control and execution rights, with another person's approval as the
missing step. Whether it should also cover Run-only access to fixed prepared
scripts is not yet decided. SCCM_RunStatusFilter remains a proposed name.
None of these design decisions authorizes code or schema edits.

| Source kind | Relationship kind | Destination kind | Design traversal/status |
|---|---|---|---|
| SCCM_AdminScope | SCCM_RunScript | SCCM_ClientDevice | Traversable; name selected |
| SCCM_AdminScope | SCCM_RunScript | SCCM_Collection | Traversable with complete coverage; name selected |
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_ClientDevice | Non-traversable; name selected, eligibility under clarification |
| SCCM_AdminScope | SCCM_RunScriptWithApproval | SCCM_Collection | Non-traversable; name selected, eligibility under clarification |
| SCCM_AdminScope | SCCM_RunStatusFilter | Computer | Traversable; proposed name awaiting review |

- [SCCM_RunScript](../edges/SCCM_RunScript.md): establish chosen-code
  control, valid approval under the observed policy and authority to request
  execution on qualifying clients. Create, Approve and Run combined do not
  bypass the default restriction on approving one's own script. A whole-device-
  collection summary still requires complete coverage.
- [SCCM_RunScriptWithApproval](../edges/SCCM_RunScriptWithApproval.md): preserve
  approval-dependent information without creating an attack path. Its panel must
  identify the outstanding approval and avoid implying another person cooperates.
  Finalize the prepared-script eligibility question before implementation.
- [SCCM_RunStatusFilter draft](../edges/SCCM_RunStatusFilter.md): establish site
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

The selected whole-collection rule is sound: an incoming capability can use the
collection only when every reachable destination qualifies. The implementation
must enforce this across every relevant incoming and outgoing connection.

The current
[graph-edge model](../../src/openhound_sccm/models/graph_edge.py)
sets traversability from the relationship kind. Adding SCCM_HasMember to its
allow-list without further changes would affect every emitted instance of that
kind, including User and Group destinations.

Specify the exact source/destination traversal rules. Keep raw user/group
membership informational under the selected individually checked user-output
design. Do not assume different endpoint kinds automatically receive different
traversal settings.

Withhold a collection summary when complete qualifying coverage cannot be
established. Preserve independently supported individual targets. Decide
explicitly whether an empty collection receives an execution summary; an empty
or truncated read must not establish whole-population coverage accidentally.

### Checks

- Audit every traversable entry to a collection, including existing containment
  and infrastructure paths. Collection Read or membership editing must not
  inherit execution authority.
- Follow all traversable paths leaving the collection. Check SCCM_SameHostAs and
  any retained user-association paths, not just immediate membership.
- Test device, User, and Group membership, partial population coverage, successful
  empty reads, failed/truncated reads, and unsupported client platforms.
- Test a later import after a member or capability is withdrawn. A new correct
  collection summary does not prove an obsolete imported path disappeared.

The separate execution-membership relationship remains a considered alternative
in the original design. It distinguishes facts from execution targets, but does
not repair an incoming capability that covers only part of a shared target list.
This review does not reopen the selected reuse of HasMember by default.

## Held and grantable administration

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignAllPermissions | SCCM_Site |
| SCCM_AdminScope | SCCM_AllPermissions | SCCM_Site |

Both are intended as traversable potential paths, with different meanings.
Independently justified provider/database variants keep their own sources and
explanations; they are outside this ordinary RBAC calculation.

### SCCM_AssignAllPermissions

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

### SCCM_AllPermissions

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

## Custom role changes

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_ModifySecurityRole | SCCM_SecurityRole |
| Group | SCCM_ModifySecurityRole | SCCM_SecurityRole |
| Computer | SCCM_ModifySecurityRole | SCCM_SecurityRole |

These are candidate principal combinations requiring verified authority.
SCCM_ModifySecurityRole remains informational. It describes control of a custom
role definition; it does not transfer its holders' identities or assignments.
Its rationale should remain true even if role nodes gain outgoing relationships.

The calculated consequences start at AdminScope. Complete a table for each
supported execution category and for delegation obtained after role editing.
SCCM_ModifyRoleToExecuteAsSystemOnDemand remains an illustrative name awaiting
review, not approval of an entire unnamed family.

For every consequence, identify the editable role, observed and addable
operations, the actor's usable assignments, required boundaries, and any
reconnection or additional action. Ordinary held execution and role-editing
execution retain separate explanations.

Define the calculation's stopping condition. The recommended principle is to
continue only when a supported allowed change adds usable authority, retain the
sequence that explains it, and stop when no further authority is added. A role
change that repeats already established authority must not produce endless work
or endless explanations. Exact supported sequences still need definition.

Test built-in immutable roles, an editable role held only by an unrelated
principal, an actor-held custom role, a role inherited through a verified group,
multiple relevant boundaries, and successive changes. Creating a powerful role
does not establish permission to assign or use it.

## Sharing calculated access

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Group | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Computer | SCCM_HasEffectiveAccess | SCCM_AdminScope |

These are the selected AD entry combinations. Actual authority must be
established for the particular principal. Supported local identities need their
own reviewed combinations.

Start with sharing only identical, completely checked outgoing capability sets
within the correct hierarchy. Compare actions, targets, execution rights,
timing, and material prerequisites. A shared role name, collection list, or
scope list alone is insufficient.

Keep each actor's proof paired with the result even where different assignments
independently establish equivalent access. Do not require identical native
assignments merely because a result is shared. Defer overlapping-subset
factoring until the simple design is correct and measured, as the existing
proposal already recommends.

An independently sufficient group can supply its own entry. Cross-group
combinations belong to the verified actor. Check conditions that depend on the
individual person, including script-author restrictions, before assigning a
uniform group capability.

Agree reproducible IDs and withdrawal/import behavior together. A changed set
of outgoing capabilities must not accidentally leave a previously shared
principal attached to capabilities they no longer hold.

Compare the graph with independently specified expected actor/action/target
results, including identity, timing, and prerequisites. Do not derive the
expectations from the output being checked. Measure supporting evidence as well
as attack edges.

### Selected site summary for unrestricted administrators

**Agreed decision:** summarize verified unrestricted administration through
SCCM_AllPermissions to each appropriate SCCM_Site. Omit the individual deployment,
hijack and other method edges supported only by that same broad grant. Retain
their explanations, checked conditions and supporting assignments as evidence.
This selection changes the proposed output; it does not authorize implementation.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AllPermissions | SCCM_Site |

```mermaid
flowchart LR
    actor["Alice: AD User"] -->|SCCM_HasEffectiveAccess| scope[SCCM_AdminScope]
    scope -->|SCCM_AllPermissions| site["SCCM_Site: PS1"]
```

Keep separately granted restricted routes visible when they would remain after
removing the broad grant. For example, Alice also independently holds application
authoring and deployment authority on Workstations. Keep that qualified
SCCM_DeployApplication route alongside the site summary, with its own evidence.
Do not count permissions supplied by the broad grant when deciding whether the
restricted route survives. Otherwise removing Full Administrator would appear
to fix access that another assignment still permits.

The supporting Composition view must identify the actual paired assignments.
This illustrative evidence view uses existing kinds; the assignment label
describes retained evidence rather than a new graph kind or property format.

```mermaid
flowchart LR
    actor["Alice: AD User"] -. SCCM_IsMappedTo .-> admin[SCCM_AdminUser]
    admin -. "SCCM_IsAssigned: verified unrestricted operations, All scope, both global roots" .-> role["SCCM_SecurityRole: Full Administrator"]
```

Keep each independent restricted route's supporting assignments separate from
this broad assignment. Inherited authority additionally needs the verified
membership chain. Custom permission combinations must establish the same
unrestricted authority through the same calculation before receiving a summary.

Whole-collection summaries already reduce repeated output where every reachable
member qualifies. For illustration, four qualifying deployment methods over a
10,000-device collection need four action edges into the collection, plus its
shared membership edges, rather than 40,000 method-to-device edges. Equivalent
actors may also share their calculated scope. These are example counts, not
measurements.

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
- Reimport after a grant change must withdraw the obsolete summary and preserve
  only the access still established by the new snapshot.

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
| SCCM_IsAssigned | Keep informational; preserve each role's own collection/scope assignment. |
| SCCM_IsMappedTo | Require verified identity correlation and specify the final traversal setting explicitly. |
| MemberOf | Preserve verified AD security membership chains and the actual principal types. Do not guess absent nesting or combine unrelated people. |
| MemberOfLocalGroup | Retain native informational membership; calculate qualifying SCCM entries rather than expecting this edge to carry traversal. |
| LocalToComputer | Preserve native ownership meaning and identity conventions; ownership does not establish SCCM administration. |
| AdminTo | Represent separately established host control and its separately justified SCCM consequences. |
| SCCM_SameHostAs | Require verified client/AD correlation. Missing correlation suppresses this link, not an otherwise supported SCCM client execution route. |

Test reused names, conflicting or reinstalled client records, different
same-name local accounts, built-in local group IDs reused across hosts, domain
controllers, nested/cyclic group data, and missing memberships. An account that
fails AD resolution is not automatically local.

Explicitly decide the disposition of existing SCCM_HasPrimaryUser,
SCCM_HasCurrentUser, and SCCM_HasADLastLogonUser attack shortcuts. A raw association
must not bypass the selected execution and activity rules through an older
traversable path.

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
Three edge documents now cover complete script execution, non-traversable
approval-dependent script information and the proposed status-filter action.
Remaining rules and the status-filter name are under review; these documents do
not complete the required documentation of all final emitted kinds.

### Optional security scope nodes

Defer informational SCCM_SecurityScope nodes unless their inspection benefit
justifies their collection, schema, supporting relationships, and maintenance.
Paired scope IDs/names are sufficient for a correct calculation. Informational
nodes can improve inspection, but do not establish object associations or reduce
attack edges by themselves. This is a choice about an unapproved addition,
rather than removal of an approved node kind.

### Required verification before implementation approval

Resolve the owner choices, identify exact supported source fields and routes,
and approve the concrete graph specification. Verify technical questions without
turning them into new owner policy questions. Keep collector, schema, shared
repository, and lab-write approval boundaries explicit.

The finished implementation will need checks for each supported route and its
important negative cases, grouped evidence and rendering, shared scopes with
different conditions, incomplete/conflicting provider reads, notification
dependencies, and withdrawn access after a later import.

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
