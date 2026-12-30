---
id: ope-a214
status: open
deps: []
links: [ope-aa39, Ope-rhzx]
created: 2026-07-16T18:51:17Z
updated: 2026-12-29T23:40:28Z
type: task
priority: 3
tags: [sccm, graph, edges, composition, entity-panel]
---

# SCCM edge Composition property + admin-user AssignAllPermissions gap

The owner approved the [general graph design clarifications](../docs/proposals/2026-12-16-general-graph-design-principles.md).
The examples cover outstanding approval, identity changes after a deny,
ambiguous identity matches, reuse of one role across scopes, incomplete
collection membership, and the evidence for each actor and action in Composition.

The selected future names are SCCM_HasFullControl, SCCM_AssignFullControl and
SCCM_ModifyRoleToFullControl, with the
[approved five endpoint combinations](../docs/proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits).
Earlier AllPermissions/AssignAllPermissions wording below refers to the current
implementation or earlier naming; collector/schema renames remain unimplemented.


The [permission-edge design](../docs/proposals/2026-11-20-sccm-permission-edges.md)
records the agreed distinction: retain `SCCM_AllPermissions` for administration
already held and reuse `SCCM_AssignAllPermissions` for authority to grant it.
It records Add-only prerequisites, role modification, group combinations, and
verified Windows-principal entries to SCCM_AdminScope for
administrator-derived permission paths. SCCM_AllPermissions originates from
AdminScope for RBAC authority while preserving its meaning. It explains
the decisions and alternatives. Use that design over the unresolved naming
question in the original description below; final evidence properties, route
checks and schema still need review.
The owner selected explicit execution and delegation actions in place of the
seven role-named shortcuts. Retire SCCM_IsAssigned in the new design. In
Composition, show the source grant via SCCM_HasAssignment and its role,
collections, and scopes via SCCM_Contains. Update queries and saved searches
that use the old links when implementing the change. SCCM_HasFullControl
describes administration already held.
The selected site-level summary replaces individual methods supported only by
the same verified unrestricted grant. Retain their checked evidence and keep
independently granted restricted routes that would survive removal of the broad
grant. A Full Administrator role name alone does not qualify for the summary.
The selected short application action names cover both SYSTEM and user
execution. State initial rights prominently in each route's explanation and
keep that identity paired with its own assignments, target and execution event.
Several independently sufficient application routes with the same source,
destination and action kind use one edge with separate entity-panel explanations.
Preserve each route's evidence and remediation; removing one leaves valid
alternatives visible. The linked design records the remaining storage and
rendering checks.
The owner selected retaining SCCM_DeployApplication, SCCM_DeployBaseline,
SCCM_DeployPackage and SCCM_DeployTaskSequence to a confirmed empty device
collection when each method's chosen-code control and deployment authority are
established.
State confirmed emptiness and no current device execution targets in the panel;
require a successful complete membership read. Missing or incomplete reads do
not confirm emptiness, and no future members are inferred. Recalculate coverage
and withdraw obsolete member paths when membership changes. The
[application](../docs/edges/SCCM_DeployApplication.md),
[baseline](../docs/edges/SCCM_DeployBaseline.md),
[classic package/program](../docs/edges/SCCM_DeployPackage.md) and
[task-sequence](../docs/edges/SCCM_DeployTaskSequence.md) edge documents record
worked cases and required checks. This does not waive any HijackDeployed
scheduled future-run requirement.
The owner also approved recording the reusable
[empty-container authority principle](../docs/proposals/2026-12-16-general-graph-design-principles.md#preserve-proven-authority-over-a-confirmed-empty-container):
preserve proven authority over a confirmed empty container without inventing
member targets. Its example, considered alternatives and checks do not approve
new graph kinds or implementation.
The owner selected SCCM_SecurityScope nodes for visual remediation in Composition,
with non-traversable supporting scope relationships, preserving the exact
role/scope/collection assignment pairing and highlighting the source association
to change. Retain alternative grants so removing one scope association is not
presented as sufficient when another route survives. Exact supporting
relationship names/endpoints are selected below; source and schema checks remain. The owner selected layout B:
SCCM_RoleAssignment contains each source grant's role, collections and scopes;
SCCM_AdminScope contains effective permissions calculated for the actor from all
applicable SCCM_AdminUser records, including group-backed records. Assignment
support is informational. Verify source assignment grouping/identity, the actual
Composition display and collection coverage before implementation. This design
selection does not authorize code or schema edits.
The owner requested a comparison of both Composition layouts after questioning
whether the proposed assignment node duplicates AdminScope. The
[full comparison](../docs/proposals/2026-12-08-permission-edge-review.md#comparison-the-same-complete-composition-in-both-layouts)
uses identical actors, grants, targets and calculated attack paths, showing
AdminScope in both. One layout keeps assignment details on relationships; the
other adds informational SCCM_RoleAssignment nodes. Layout B is now selected;
layout A is retained as the considered smaller alternative. Exact supporting
relationships are now SCCM_HasAssignment and SCCM_Contains.
At the owner's request, the distinction is captured in the seven action-edge
documents and their 15 Composition diagrams. The new
[SCCM_HasEffectiveAccess reference](../docs/edges/SCCM_HasEffectiveAccess.md)
includes the cross-group User case without a personal administrator record,
independently sufficient Group and verified Computer cases, and rejected paths.
The edge-documentation standard also records the selected source-grant/result
distinction.
Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations under different owners stay separate; the
Role, Collection and SecurityScope reference nodes may be shared. Assignment
identity includes its owning administrator record. Multiple calculated
AdminScopes may use the same original group-backed grant as evidence without
copying it per inheriting user. The effective-access edge reference records the
separate-owner example and rejected shared-assignment layout. Source fields and
repeated records under one owner still need verification before implementation.

The owner approved the reusable
[independent grant identity principle](../docs/proposals/2026-12-16-general-graph-design-principles.md#independently-removable-grants-need-separate-identities).
It preserves independently removable grants while allowing shared reference
nodes and reuse of the same original inherited group grant as evidence. The
general document includes the selected Composition, rejected merged-grant
alternative, remediation limits and required future checks.

The owner selected non-traversable SCCM_HasAssignment from SCCM_AdminUser to
SCCM_RoleAssignment and SCCM_Contains from SCCM_RoleAssignment to
SCCM_SecurityRole, SCCM_Collection or SCCM_SecurityScope. Contains references
components of the original grant; it does not mean ownership of shared objects
or establish how permission boundaries combine. The separate HasRole,
AppliesTo and IsLimitedTo names were considered but not selected.
[HasAssignment](../docs/edges/SCCM_HasAssignment.md) and
[Contains](../docs/edges/SCCM_Contains.md) now have their own edge references.
Selected Composition diagrams and both proposals use these names. Source
verification, schema approval and implementation remain outstanding.

The owner selected sharing an SCCM_AdminScope only when the actors' complete
calculated results match within the correct hierarchy: actions, targets,
execution rights, timing and material prerequisites. Informational outgoing
claims must also be actor-correct. Preserve separate actor-specific proof even
when different grants yield equal results; do not merge source assignments.
Different complete results use separate AdminScopes, with overlapping-subset
sharing deferred. The [effective-access sharing case](../docs/edges/SCCM_HasEffectiveAccess.md#case-actors-share-an-identical-complete-result)
shows equal results, complete Composition, rejected unequal-result sharing and
the valid but unselected always-separate alternative. Exact result identity,
Composition proof selection and withdrawal/import checks remain outstanding.

The owner selected permission-change behavior for shared AdminScopes: recalculate
each actor's complete result, withdraw the changed actor's obsolete entry, and
reuse a matching result or create a separate AdminScope for remaining
capabilities. Other actors retain the original result while independently
qualified. Do not change a shared result for one actor without checking everyone
attached. Failed or incomplete reads do not confirm revocation. The
[changed-permission case](../docs/edges/SCCM_HasEffectiveAccess.md#case-an-actors-permissions-change-after-sharing)
shows Alice's corrected paths, Bob's surviving paths, full Composition and the
rejected obsolete-entry path. Exact result IDs, sufficient source coverage and
the actual withdrawal/import mechanism remain unverified; a new result ID alone
does not prove cleanup of an already imported graph.

At the owner's request, the [role-editing layout comparison](../docs/proposals/2026-12-08-permission-edge-review.md#compare-action-specific-consequences-with-one-explicit-role-change-step)
now shows action-specific consequences versus one explicit role-change step
into an actor-correct obtainable AdminScope. Both use the same actors, shared
role, separate source grants and different collection boundaries. Complete
Composition diagrams preserve supporting records; a rejected shared-role route
shows why keeping only editors who hold the role still leaks another holder's
boundary. Application/package references link the comparison. Neither candidate
is newly selected; the generic step's name/endpoints, current versus obtainable
state, sharing and sequence rules remain for review. No implementation is approved.

The owner requested retaining the [four collection coverage diagrams](../docs/proposals/2026-12-08-permission-edge-review.md#four-collection-coverage-diagrams-retained-for-implementation)
and accounting for them in the completion plan. The plan now explicitly checks
partial future-run coverage, a smaller fully qualifying real collection,
incomplete membership with an independently verified target, and complete
membership with unknown target execution evidence. The application/package
references link the cases. Preserve normal collection summaries to limit action
edge count; distinguish confirmed absence from unknown and assess changes the
actor can make. These are planned checks, not completed integration tests.
The owner wants to continue reviewing downstream role-editing attack paths,
combining edges where the permissions and useful meaning permit it while
preserving action, boundary, timing and remediation accuracy. The broader ModifyRoleAndDeploy/Hijack names were subsequently selected,
alongside the script and status-filter consequences recorded below.

The owner authorized a live lab investigation of whether role-editing hijack
adds targets not covered by fresh deployment. The
[focused package report](../docs/research/2026-12-17-role-modification-deploy-versus-hijack.md)
records a successful counterexample: identical starting Security Roles Read/Modify
rights and expanded full operation lists, but an outside account can edit the
existing deployed program and obtain SYSTEM execution while fresh deployment
and boundary expansion are denied. A fresh inside account's identical native
deployment request succeeds. An initial refresh diagnostic is preserved; the
successful repeat resaves an unchanged assignment and explicitly records observer
policy retrieval/evaluation. Four new offline checks plus the original 24 pass.
The independent audit found zero temporary objects/accounts/client policies or
markers; complete reads of all 15 original roles match the retained baseline.
The snapshot helper was corrected to fetch lazy Operations for future runs;
raw evidence remains intact and the separate full-role audit supplies that proof.
Keep deployment/hijack consequences distinct. The broader family names are now selected below; only classic packages were
rerun in this focused investigation. No
collector, schema, shared-library or dependency changes were made; no staging,
commit or push was performed.

Lab-change validation: 28 recorded-evidence checks and 20 required collector
regression checks passed; Ruff across src/tests and Mypy across 66 source files
passed. The regression checks require the sibling shared-library source on
PYTHONPATH because the locked published 0.1.4 lacks graph.files and
integration_testing.reports. The published-package import failure is an
independent baseline dependency/release gap, not repaired in this investigation.

The owner selected four role-editing consequence names:
[SCCM_ModifyRoleAndDeploy](../docs/edges/SCCM_ModifyRoleAndDeploy.md),
[SCCM_ModifyRoleAndHijack](../docs/edges/SCCM_ModifyRoleAndHijack.md),
[SCCM_ModifyRoleAndRunScript](../docs/edges/SCCM_ModifyRoleAndRunScript.md) and
[SCCM_ModifyRoleAndRunStatusFilter](../docs/edges/SCCM_ModifyRoleAndRunStatusFilter.md).
All originate at AdminScope and require complete verified obtainable routes.
Deploy/Hijack group applications, baselines, packages/programs and task sequences;
each panel preserves the exact independently sufficient mechanisms and target
boundaries. Hijack retains an established future-operation requirement, scripts
retain satisfied approval rules, and status filters reach the actual executing
site-server Computer. The selected consequence-edge layout has no intermediate
post-edit result node. Earlier workload-specific ModifyRoleTo names and the
generic-step layout remain considered alternatives. All four references now have
paths, complete Composition, examples, alternatives, endpoint rows and evidence
limits. The new [SCCM_ModifyRole reference](../docs/edges/SCCM_ModifyRole.md)
keeps definition control informational, including roles held only by unrelated
administrators. Ordinary action references, proposals, plan and documentation
standard record the selection. The post-edit script case with another person's approval still missing is now
selected as non-traversable information below. No new live
experiment, collector code, schema or dependency change is authorized by this
selection.

The owner selected
[SCCM_ModifyRoleAndRunScriptWithApproval](../docs/edges/SCCM_ModifyRoleAndRunScriptWithApproval.md)
as a separate non-traversable consequence from AdminScope to SCCM_Collection or
SCCM_ClientDevice. The permitted role edit must be established to supply
chosen-code control and Run Scripts execution rights, with another person's
approval the remaining external requirement. The role edit itself remains
required; do not claim those rights are already held. Verify all other
actor-controlled prerequisites and assess any established approval/policy-change
route without assuming cooperation. Keep the edge informational through collection
membership and actor-correct when AdminScope is shared. The edge reference now
contains selected paths, complete Composition, endpoint rows, rejected traversal
and already-held shortcuts, omission/result-node alternatives and evidence limits.
Both proposals, the completion plan and related script references record the
selection. This is the fifth role-editing consequence, alongside four traversable
ones; source/field/schema checks remain unimplemented.

The owner selected a [distinct unrestricted role-edit summary](../docs/proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
from current AdminScope to each site where a verified permitted edit demonstrably
yields unrestricted SCCM administration. Omit individual role-edit execution
edges supported solely by the same broad proof, retaining complete method
evidence and independently sufficient narrow routes. Preserve the edit
prerequisite; ordinary AllPermissions must not imply the authority is already
held. A copied full operation list, role name or root-collection names alone
are insufficient. Informational approval-dependent findings retain their own
eligibility. The proposal has the selected path, full Composition, independent
narrow example and rejected/considered alternatives. Related edge references,
main proposal, plan and documentation standard record the rule. The exact edge
name, fields, traversal contract and schema still require review; this selection
does not authorize new lab or collector changes.

The owner confirmed the unrestricted role-edit summary's boundary: it changes
role operations and requires the necessary collection and scope coverage already
assigned. It does not bundle granting new roles/collections/scopes to an
administrator. An unchanged-assignment refresh can be recorded, but real
assignment expansion requires a separately verified grant/change and its actual
allowed boundaries. The owner requested clearer names across these meanings.
The [related naming recommendations](../docs/proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits)
now recommends HasFullAdmin for held unrestricted authority, AssignFullAdmin
for the combined administrative assignment action, ModifyRole for definition
control and ModifyRoleToFullAdmin for completing unrestricted authority within
already sufficient boundaries. It retains all five selected ModifyRoleAnd
execution/approval names rather than introducing Edit synonyms. These replacement names are
recommendations for review, not yet selected; no kind, code, schema or reference
filename has been renamed. Both proposals, plan, related edge references and
standard record the clarified boundary.

The owner clarified naming preferences: use SCCM's actual permission action
words where possible, remain descriptive and avoid long-winded names. The
naming review now keeps Modify rather than Edit and Assign rather than Grant.
It explicitly distinguishes native operations from outcome names: AssignFullAdmin
combines native Administrative Users Add/Modify checks; Hijack and RunStatusFilter
retain execution meaning with the exact object Modify or Site Manage Status
Filters/Read requirements in their proof. These core replacement names remain
recommendations; the five previously selected ModifyRoleAnd consequences remain
selected and unchanged. No code, schema or edge-reference filename is renamed.

The owner selected FullControl wording and all five source/destination pairs:
AdminScope -> SCCM_HasFullControl -> SCCM_Site;
AdminScope -> SCCM_ModifyRoleToFullControl -> SCCM_Site; and
AdminScope/Computer/MSSQL_Database -> SCCM_AssignFullControl -> SCCM_Site.
The [three references and exact endpoint rows](../docs/proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits)
record already-held authority, usable assignment/control routes and role edits
within already sufficient assignment boundaries. All three are traversable when
qualified. FullControl means unrestricted operations plus collection/scope
coverage, not a restricted Full Administrator assignment. Preserve the independent
SMS Provider host route's topology assumptions and eligible hierarchy coverage;
site databases reach their own associated non-secondary site and retain their
confidence. Do not create duplicate direct principal-to-Site RBAC paths.
The three new edge references contain worked cases, full Composition, source
coverage, remediation, alternatives and evidence limits. Both proposals, plan,
related edge diagrams and standard use the selected future names. Current code,
schemas, fixtures, README and raw lab evidence still use their existing emitted
names, SCCM_AllPermissions and SCCM_AssignAllPermissions. No implementation,
schema or shared-library change is authorized. The owner also selected SCCM_ModifyRole for non-traversable definition control.

The owner selected the informational definition-control name SCCM_ModifyRole,
replacing the earlier design name ModifySecurityRole. The
[renamed edge reference](../docs/edges/SCCM_ModifyRole.md) retains User, Group and
Computer source rows to SCCM_SecurityRole, requiring verified authority for each.
It stays non-traversable, changes only custom-role operations and transfers no
holder identity or collection/scope assignment. Proposals, plan, Composition
diagrams, related edge references and standard use the selected name. The old
reference filename was renamed; collector code, schemas and raw lab evidence
were not changed.

The remaining [restricted-assignment execution question](../docs/proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution)
is now explicit: an actor may be able to use Administrative Users Add/Modify to
obtain a powerful existing role within restricted boundaries without editing a
role definition. Do not label that ModifyRoleAnd execution or unrestricted
AssignFullControl. The saved grant tests establish the narrow-grant behavior;
the exact subsequent code-execution combination still requires its own proof.
The deployment consequence was subsequently selected as AssignRoleAndDeploy
below; the remaining assignment outcomes are selected below.

The owner selected [SCCM_AssignRoleAndDeploy](../docs/edges/SCCM_AssignRoleAndDeploy.md)
as a separate traversable consequence from AdminScope to qualifying device
collections, individual clients or individually verified user-targeted Users.
It requires native Administrative Users Add/Modify, a permitted existing-role
assignment to an identity the actor can use, and a complete chosen-code deployment
route. No role-definition edit or unrestricted FullControl is implied. Keep
Add/new-entry and Modify/existing-record proofs separate, with actor control and
actual role/collection/scope boundaries. The reference has full current-source
Composition, group-inherited Add without a personal SCCM record, correct future-
assignment treatment, endpoint cases, alternatives and evidence limits. The
saved narrow-grant tests do not themselves prove the exact application execution
sequence. Both proposals, plan, related deployment references and standard
record the selected design. The additional assignment consequences are selected below. No new live
experiment, code, schema or dependency changes are authorized by the selection.

The owner selected the four additional assignment consequences. All start at
AdminScope and preserve a complete native Add/Modify proof and usable recipient.
Hijack requires a verified future operation. Run Scripts requires chosen-code
control and satisfied approval. Status filters reach the actual site server.
The script case with external approval still missing remains non-traversable.
The [proposal and edge references](../docs/proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution)
record endpoint pairs, Composition and verification needs.

The selected SCCM_RunScript represents complete execution authority. The owner
also selected SCCM_RunScriptWithApproval as a separate non-traversable edge for
approval-dependent information. The owner confirmed that chosen-code control
and execution rights must already exist, with another approver's approval as the
only missing step. Run-only access to fixed prepared scripts qualifies for
neither script edge. Do not let the informational relationship or its Composition
imply approval or complete execution authority.
The owner selected SCCM_RunStatusFilter for traversable chosen-command execution
through a usable matching status event on the actual executing site-server
Computer. No SCCM client or device collection is required for this site action.
The [edge document](../docs/edges/SCCM_RunStatusFilter.md) records the selected
meaning and remaining evidence, source-read and implementation checks; this
decision does not approve code or schema changes.
`SCCM_ModifyRole` is informational and non-traversable. Its usable
execution/delegation consequences are calculated access paths with the required
role change and assignment boundaries retained as supporting evidence. Use one
AdminScope-only permission output: Windows principal -> SCCM_HasEffectiveAccess
-> SCCM_AdminScope -> calculated action -> target. Do not require the acting
identity to pass through an SCCM_AdminUser record or emit a direct-output mode.
Validate the graph against independent expected capabilities and measure resource
use. Treat RBAC relationships and collections as a fresh design without separate
legacy rules. An action edge from AdminScope can name the required role change;
exact combined names and final schema still need review.

Follow the required [edge documentation standard](../.agents/standards/edge-documentation.md).
The owner requires a Mermaid Composition view for each explained route, alongside
the selected and rejected attack-path diagrams. Show the supporting membership
chains, identity mappings, paired role/scope/collection assignments, target
membership and correlation, and role-modification support where relevant.
Highlight remediation points and keep independent sufficient routes distinct.
Composition visibility does not change traversability. Keep unmodeled
object/deployment facts as evidence unless new graph kinds are explicitly
approved. Main explanations no longer need Cypher; technical queries can remain
in the evidence section. Validate the actual implemented Composition view against
these expectations when that feature is built.

Deferred from ope-aa39. (1) Add a 'composition' string property + Cypher to edges that need a BloodHound Composition tab (starting with the admin-user 'assign all permissions' path: SCCM_IsAssigned to a Full/Security Admin role [roleID SMS0001R/SMS000FR] + All Systems/All Users collections [collectionID SMS00001/SMS00004], with site recursion over SCCM_AdminsReplicatedTo). (2) INVESTIGATE collector gap: the SCCM_AssignAllPermissions abuse text lists 'SCCM admin user' as source principal #1, but transforms._edge_assign_all_permissions/_edge_mssql_db_assign_all emit SCCM_AssignAllPermissions only from Computer(SMS Provider)/Database->Site; the admin-user case is emitted as SCCM_AllPermissions instead. Decide whether an admin-user->SCCM_AssignAllPermissions edge should be emitted, or whether the composition belongs on SCCM_AllPermissions. (3) Reconcile spec schema names (SCCM_SameAdminsAs, SourceSiteIdentifier, SiteIdentifier) with our actual (SCCM_AdminsReplicatedTo, roleID/collectionID/rootSiteCode/sourceSiteCode).

## Notes

**2026-07-17T14:39:32Z**

Also relevant: MSSQL edge help now authored in SCCM extension (SCCM-local per low-reuse). If MSSQL extension mirrors these, note upstream MSSQLHound.ps1 MSSQL_GetTGS setspn bug (references login instead of SQL server).

**2026-07-20T19:56:58Z**

Scope pairing (2026-07-20): work jointly with Ope-rhzx (same underlying decision). Ope-rhzx ('Individual Permissions') is the still-unimplemented granular per-operation permission enumeration (SCCM_AssignSpecificPermissions). This ticket's item (2) — whether the admin-user path emits admin-user to SCCM_AssignAllPermissions or carries the composition on SCCM_AllPermissions — is the governing decision for both. Resolve once, then implement the edge composition property + the specific-permissions edges together.

The first release covers one permission-changing action per consequence.
Routes requiring both a role-definition edit and an administrator assignment
change are tracked separately in [combined SCCM role and assignment changes](3-combined-role-assignment-routes.md).
The follow-up does not block this work.

The owner approved keeping independently proven routes when provider reads
are incomplete. Report which evidence is missing and which coverage is unknown.
The [incomplete-read rule](../docs/proposals/2026-12-08-permission-edge-review.md#unknown-conditions-and-accepted-assumptions)
includes the deployment versus hijack example and validation cases. Each run emits a point-in-time assessment. Reconciliation of previously
imported edges and presentation of historical access are outside collector scope.

The owner selected showing all independently verified routes in Composition.
Group alternative complete grant proofs under each route and preserve their
own evidence even when nodes are shared. The [Payroll and Inventory example](../docs/proposals/2026-12-08-permission-edge-review.md#evidence-that-stays-paired)
shows what survives revocation of one or both Payroll grants.

The [edge reference inventory](../docs/edges/README.md) now covers the four
direct hijack kinds and retained collector relationships, including current
SCCM user observations, identity mapping, replication, clients, stored
accounts, local-admin requirements, relay edges and emitted AD/MSSQL kinds.
The owner selected retaining all three Has*User edges as traversable. The edge
references show conditional user reachability from sufficient host control.

The edge references also document Composition for retained kinds. They show
modeled support separately from properties and observations, identify the
evidence to inspect for remediation, and illustrate rejected inferences.
The diagrams describe current and selected behavior. Actual BloodHound
Composition rendering remains a separate fixture check.
