---
id: Ope-rhzx
status: in_progress
deps: []
links: [ope-a214, ope-0495]
created: 2026-05-28T13:32:31Z
type: feature
priority: 1
assignee: Mayyhem
tags: [sccm, adminservice, rbac, permissions]
updated: 2026-12-30T00:27:00Z
---

# Individual Permissions (Port from PowerShell)

## Adversarial design review (2026-12-29)

Resolve these findings before approving the permission graph for release:

- Check that user-only execution cannot continue into paths requiring control
  of the host or a different user's session. Check that an Add-only route
  depends on a usable recipient. Edge details cannot enforce either condition.
- Import a second snapshot in BloodHound that revokes Alice's access but leaves
  Bob's intact. Confirm how the old path disappears and how a partial read is
  reported. Test this with the [shared scope](../docs/proposals/2026-12-29-sccm-adminscope-per-principal.md)
  and [shared target list](../docs/proposals/2026-12-29-shared-sccm-device-action-results.md)
  layouts before using either.
- Start with a scope per actor and verified device edges in the comparison.
  Before enabling sharing, show that reviewers can identify the right actor,
  device and source grants in BloodHound. Compare shortest paths and saved
  searches as well as reachability.
- Set limits for provider reads, collector time and memory, upload size, and
  BloodHound search and panel response time. Test overlapping but unequal
  target lists and many alternative grants. Group equivalent grant alternatives
  without listing every combination or losing which grants work together.
- Resolve the older collection-membership shortcut diagrams against the
  selected informational membership rule. Verify what Full Control summaries
  preserve for method-specific searches and remediation.

These are design findings. The edge proposal and
[general principles](../docs/proposals/2026-12-16-general-graph-design-principles.md)
still need the owner's decisions. No live validation was performed.

## Current completion scope (2026-11-09)

[The completion plan](../docs/superpowers/plans/2026-11-09-sccm-extension-completion.md)
includes custom-role permission analysis again, superseding the earlier deferral.
Use explicit execution and delegation relationships for attack paths. Preserve
built-in role names, paired assignments and remediation as supporting evidence
rather than retaining the seven role-named attack shortcuts. SCCM_AllPermissions
keeps its separate meaning of administration already held.
Use its site-level summary for verified unrestricted administration, omitting
individual methods supported only by that broad grant while retaining their
checked evidence. Preserve separately granted restricted routes that would
survive removal of the broad grant. A role name alone does not qualify.
Keep the short application action names for both SYSTEM and user execution;
state initial rights prominently in each route's explanation and preserve the
conditions for each identity separately. Application Modify can change the
identity setting in the saved lab tests; recheck execution after that change.
The [permission-edge design](../docs/proposals/2026-11-20-sccm-permission-edges.md)
records the agreed execution names and traversal behavior, role modification,
delegation, group combinations, and verified Windows-principal entry into
SCCM_AdminScope for administrator-derived permission paths. Preserve the built-in role remediation
meaning while deriving capabilities through one complete calculation. The latest
instruction treats relationships and collections as a fresh design, without
maintaining a separate set of old permission rules. The design records
the reasons, considered alternatives, affected queries and remaining evidence
requirements. Final route conditions, properties and schema still need review.
Role-definition modification is a non-traversable inspection relationship;
derive usable access through role changes separately and identify that prerequisite
on each affected execution or delegation route.
The selected design uses AdminScope-only permission output: a verified Windows
principal enters SCCM_AdminScope through SCCM_HasEffectiveAccess; calculated
actions then reach supported targets. SCCM_AdminUser records remain evidence,
not a mandatory entry hop. No direct-output mode or duplicate principal-target
permission edges. Validate expected capabilities independently and measure
edge count, elapsed time and memory over fixed inputs. Calculate complete
same-actor combinations even without Deny rules; assignment nodes alone cannot
enforce them. Recent client-derived activity can support conditional user
execution when the other route requirements pass; the agreed activity-age limit
is seven days relative to the collection snapshot, retaining the client and both
activity and observation times. User-context execution targeting users ends at
the verified AD User. For device-collection deployment set to execute as the
logged-in user, retain a traversable path to SCCM_ClientDevice and explain
the assumed possible local escalation. Use SameHostAs where an AD match exists;
an absent match does not suppress the supported SCCM client execution edge.
SYSTEM client execution ends
at SCCM_ClientDevice and uses SameHostAs for AD correlation where established.
Keep qualifying conditional user paths when --disable-possible-edges is selected.
Action-specific edges from AdminScope can expose a required role edit; exact
combined-action names, sharing details and final schema remain for review. The linked design records examples,
limits and the required comparisons.
Read the required [edge documentation standard](../.agents/standards/edge-documentation.md)
for the explanation, rejected alternatives, Composition and evidence format.
Historical placeholder edge names below are not approved implementation instructions.

Port granular SCCM RBAC permission collection from ConfigManBearPig.ps1 to the Python/OpenHound implementation. The PS1 script collects which AD principals have which SCCM security roles on which collections, mapping to SMS_Admin, SMS_Role, SMS_SecuredCategory, and SMS_Collection. The OpenHound model includes SCCM_AdminUser, SCCM_SecurityRole, SCCM_Collection node kinds but no RBAC edge collection.

## Design

Implement AdminService collection of: GET /AdminService/wmi/SMS_Admin (admin principals with RoleIDs and CategoryIDs), GET /AdminService/wmi/SMS_Role (role definitions and permissions), GET /AdminService/wmi/SMS_SecuredCategory (secured categories), GET /AdminService/wmi/SMS_Collection (collection membership for scoped permissions). Store in adminservice_sms_admins, adminservice_sms_roles, adminservice_sms_categories. In transforms.py: derive role_assignment_edges and all_permissions_edges. Resolve AD SIDs for each SMS_Admin entry to User/Group/Computer nodes. Emit EX_RoleAssignment (principal -> SecurityRole), EX_Scoped (role -> collection). Full-admin principals emit EX_AdminTo to site node.

## Acceptance Criteria

All SCCM admin principals, their roles, and collection scopes are collected. Role assignment edges appear in graph output. Full-admin principals emit EX_AdminTo edge to site node (matches PS1 behavior).

## Notes

**2026-07-20T19:56:58Z**

Scope pairing (2026-07-20): work jointly with ope-a214 (same underlying decision). The audit first graded this DONE because the role-based RBAC edges exist (IsMappedTo/IsAssigned/Contains/7 role grants/AllPermissions), but 'Individual Permissions' means the granular per-operation permissions beyond role membership, i.e. the still-unimplemented SCCM_AssignSpecificPermissions (0 lab instances; see ope-0495 gap analysis). OPEN DECISION (shared with ope-a214 item 2): should the admin-user assign-all-permissions path emit an admin-user to SCCM_AssignAllPermissions edge, or should the composition live on SCCM_AllPermissions? Resolve once, implement together.

**2026-07-31T15:37:02Z**

Status audit 2026-07-31: CORRECTLY IN PROGRESS -- code confirms the gap. SCCM_AssignSpecificPermissions is NOT an emitted edge kind: it does not appear in kinds/edges.py at all, and its only occurrence in the tree is src/openhound_sccm/integration/fixtures/edges.py:531-537, where the fixture's own description says 'constraint-less in the PS kit; presence is not asserted' -- i.e. the test kit deliberately does not check for it, so a green suite is not evidence it works. The role-based RBAC layer that the 2026-07-20 audit noted DOES exist (SCCM_IsMappedTo, SCCM_IsAssigned, SCCM_Contains, the 7 role-grant kinds, SCCM_AllPermissions, SCCM_AssignAllPermissions are all in kinds/edges.py), which is why an earlier pass mis-graded this DONE -- but 'Individual Permissions' means the granular per-operation permissions beyond role membership, and none of that is implemented. The blocking open decision is unchanged and still shared with ope-a214 item 2: does the admin-user assign-all-permissions path emit an admin-user -> SCCM_AssignAllPermissions edge, or does the composition live on SCCM_AllPermissions? Nothing can be implemented until that is answered, so this ticket is decision-blocked rather than merely unstarted.

**2026-10-21 -- Custom-role support deferred from privilege-zone design**

The owner deferred custom-role work. Continue the current privilege-zone rules
using built-in roles. This existing ticket covers the deferred permission analysis;
do not create a duplicate or treat this note as permission to implement it now.

Current code already collects `SMS_Role.Operations` and emits custom security-role
nodes. `_edge_rbac_role_grants` in `src/openhound_sccm/transforms.py` draws device
relationships only for its fixed built-in role list and explicitly skips custom
roles. `ADMIN_COLUMNS` in `src/openhound_sccm/collectors/sms_rows.py` does not retain
`SMS_Admin.Permissions`, so the graph also loses which collections and security
scopes belong to each particular role assignment.

When this work resumes, include:

- Read each role's actual object types and granted operations. A role's name or
  copied-from role is not proof of its current permissions.
- Preserve the role, collection, and security-scope assignments together. Do not
  combine a powerful role's narrow collection with another role's broad collection
  unless SCCM actually permits that combination of actions.
- Define and test the permission combinations that establish device code execution
  and ordinary authority to grant unrestricted administrative permissions. Script
  execution must account for the ability to supply code and satisfy approval
  requirements; Run Script permission alone permits previously approved scripts.
- Keep device coverage separate from administrative permission assignment. The All
  security scope and All Users and User Groups are not prerequisites for executing
  code on every device covered by All Systems. Object scopes still matter for
  access to applications, scripts, and other objects used by a particular route.
- Make the resulting control information usable by both privilege-zone rule sets:
  hierarchy-wide control and control of particular existing Tier Zero computers.
- Decide whether the same permission checks should replace the built-in-role
  shortcuts. That broader change has not been approved.
- Validate positive and negative cases, modified custom-role copies, permissions
  spread across roles, and restricted collections. Update the README, architecture
  explanation, and graph schema as required by the final approved design.

The related administrator-to-site permission-assignment decision remains tracked
in `ope-a214`. No collector behavior or graph schema changed with this note.

**2026-10-26 -- Role-specific assignment correction approved and implemented**

The owner approved preserving each administrator/role/collection pairing and the
original permission records. Collection now reads complete administrator and role
instances to retrieve lazy `Permissions` and `Operations`. Assignment edges carry
their own collection and security-scope IDs; role nodes retain their original
action records. Device access, the existing hierarchy-wide check, and the optional
administrator Tier Zero rule now use each role's actual collection assignment.
Missing or invalid detail reads cannot reconstruct access from summary lists.

Custom-role permission evaluation and the administrator-to-site edge decision
remain deferred. This ticket stays in progress for that broader work. See
`docs/changes/2026-10-26-role-assignments.md` for the approved scope, verification,
release dependency issue, and manual review/commit commands.
