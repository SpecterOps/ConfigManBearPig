---
id: ope-a214
status: open
deps: []
links: [ope-aa39, Ope-rhzx]
created: 2026-07-16T18:51:17Z
type: task
priority: 3
tags: [sccm, graph, edges, composition, entity-panel]
---

# SCCM edge Composition property + admin-user AssignAllPermissions gap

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
The owner selected explicit execution/delegation actions instead of the seven
role-named attack shortcuts. Preserve role names and remediation through paired
SCCM_IsAssigned evidence. SCCM_AllPermissions retains its already-held meaning.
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
The selected SCCM_RunScript represents complete execution authority. The owner
also selected SCCM_RunScriptWithApproval as a separate non-traversable edge for
approval-dependent information; its exact prepared-script eligibility is being
clarified in the linked design. Do not let this relationship or its Composition
imply approval or complete execution authority.
`SCCM_ModifySecurityRole` is informational and non-traversable. Its usable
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
