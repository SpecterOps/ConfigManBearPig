# Edge documentation standard

Read and follow this standard when proposing, adding, changing, reviewing or
explaining SCCM graph relationships, including documentation-only work. It is
the maintained instruction for documenting why each edge exists and why the
considered alternatives were not selected.

Keep proposed behavior separate from implemented behavior. The README describes
only what the collector emits. A diagram or worked example does not approve a
new node kind, relationship kind or schema change.

## Required document for each edge kind

Create or update `docs/edges/<name>.md` for every edge kind this collector
introduces or emits. Use the exact relationship kind, including its namespace
and capitalization, as `<name>`; for example,
`docs/edges/SCCM_HasEffectiveAccess.md`. Use one document per kind, covering each
permitted source/destination combination in its own table row and explaining
distinct routes as separate cases in that document.

Each document must follow the explanation, diagrams, Composition, remediation
and evidence rules below. A proposal, ticket, schema help entry or chat reply
does not replace the edge's own document. Link to shared technical evidence
instead of copying it, and update the document with changes to the edge's
behavior or design decisions. Retain the considered alternatives and reasons.

This includes traversable and non-traversable edges, retained edge kinds, and
native AD or MSSQL relationships emitted by this collector. For a relationship
owned elsewhere, explain this collector's evidence and reason for emitting it;
link to the owning documentation without redefining its shared meaning.

Clearly mark proposed or unimplemented behavior during design. Before publishing,
check the final emitted kinds against the kind declarations, schemas and edge
documents. Every emitted kind must have a complete, reviewed document matching
the implementation. Empty files, placeholders and unlabelled design assumptions
do not satisfy this requirement. Link the README's implemented edge reference
to these documents; keep proposals and rejected kinds out of that shipped list.

## Audience and explanation order

Write the main explanation so the owner can explain the model to an engineer.
Organize it around practical questions, with a separate node/edge reference and
linked technical evidence. Explain the current selected design rather than
retelling the discussion chronologically. Mark unresolved choices explicitly.

Each explanation uses this order:

1. Name the main relationship in the case heading. Start with a compact table:
   Source kind | Relationship kind | Destination kind. Give each combination its
   own row; never combine several kinds in one cell. State traversability and
   whether names or kinds remain provisional. Show the selected AdminScope layout
   in the diagrams. Do not make readers infer types from examples.
2. Introduce the example in bullets before stating the rule. Name the assigned
   SCCM security roles, security scopes and device/user collections explicitly;
   distinguish a role from an AD group. Then describe what the named person can
   do in an ordinary sentence. Avoid terms such as same-actor capability.
3. Show the valid path and explain why each connection is justified.
4. Show the Composition view with the supporting connections and remediation
   points for that path.
5. Show every considered alternative separately: name the rejected alternative,
   state its problem in plain English, then show its own diagram. Explain what
   conditions would make it work, or why a valid alternative was not selected.
6. Explain limitations, checked facts, accepted assumptions and missing evidence.
7. State the cause-specific remediation in one or two sentences.

Use consistent short labels for Rule, Example, Proposed paths, Composition,
Rejected alternative, Problem, Before drawing the path, Remediation and Evidence.
Write each required check as a separate action in plain English, stating what
must be confirmed rather than listing technical nouns.

## Diagrams and Composition

Use Mermaid diagrams for the proposed, rejected and Composition graph views.
Cypher is not required in the main explanation; retain implementation or
verification queries only where useful in linked technical evidence. Keep node
names, edge directions, meanings and assumptions consistent across views.
Explicitly label hypothetical names and rejected paths. A query returning a path
does not establish that its relationships are traversable.

The attack-path view answers what the actor can reach. The Composition view
answers why that path exists and which assignments or permissions can be changed
to remove it. For each case, include all relevant supporting graph relationships:

- Verified AD and local membership chains contributing required permissions.
- Verified acting-principal mappings to the supporting SCCM administrator records.
- Paired role assignments, required operations and their collection/security-scope
  boundaries, with the actual scope information shown on the relevant records.
- Target collection membership and device/AD correlation where applicable.
- Custom-role modification and assignment support where editing a role is needed.
- Every other modeled relationship necessary to understand that particular route.

Include object/deployment, approval, execution-trigger, user-activity and timing
facts needed to justify the route as annotations or linked evidence where they
are not modeled as graph nodes. A Composition picture must not silently introduce
new application, deployment or scope node kinds. Any such proposed addition needs
its own entry in the final graph specification and owner review.

Showing an edge in Composition does not make it traversable. Highlight the
selected attack route, keep other genuinely traversable supporting relationships
solid, and use dotted lines for informational relationships. Include a clear
legend and descriptive labels; do not rely on color alone. Never show all
supporting relationships as traversable merely to produce a connected picture.
Use solid arrows for traversable relationships and dotted arrows for
non-traversable relationships. Green highlights the selected attack path; red
marks rejected connections that will not be created. A missing result can be
shown as a red note, explicitly labeled as an annotation rather than a graph
node. Give each legend item its own line. Highlight removable assignment lines
in blue without adding Xs or changing the relationship name. Removing a line
from a display does not remove the underlying access. In selected layout B,
use SCCM_HasAssignment from SCCM_AdminUser to SCCM_RoleAssignment and SCCM_Contains
from SCCM_RoleAssignment to SCCM_SecurityRole, SCCM_Collection or SCCM_SecurityScope.
All are non-traversable. SCCM_IsAssigned belongs to current-code evidence or
explicitly considered older layouts; do not reuse it for the selected grant
connections. MemberOf is the separate AD group-membership kind. MemberOfLocalGroup records native
local-group membership. Use the exact native or SCCM kind for the fact being
shown; never substitute one for another.
Put unmodeled supporting facts in a plainly named list below the graph rather
than an unexplained evidence-panel box that could be mistaken for a new node
kind or a promised interface feature.

Show every independently verified route in the selected edge's Composition.
Group alternative complete grant proofs under the execution route they support.
Shared nodes may appear once when their evidence remains attributable to each
route and proof. For a route combining
permissions, show every required contributing assignment without borrowing a
different actor's grants. Show alternate sufficient routes distinctly so removing
one assignment is not presented as eliminating access that another route retains.
Connect each proposed remediation to the actual record or permission responsible.

Use explanatory captions rather than terse categories. Examples are: "This
would incorrectly give Alice access to Client2", "This works only when every
reachable member qualifies", and "This also works, but adds repeated edges".
Do not describe a valid alternative as technically impossible.

## Examples, evidence and length

Use the same example cast: Alice, Bob, Servers, Client1 and Client2. Introduce
authoring and deployment AD groups only in cases explaining group inheritance;
otherwise use explicit SCCM role assignments. Extend the cast only where needed,
and clearly distinguish hypothetical examples from retained lab facts.
State exactly which permission behavior has lab evidence and which example
identities, group combinations or proposed graph outputs remain untested. Do not
label the whole example hypothetical when some underlying behavior was tested.
Cover all foreseen cases and every alternative discussed. Maintain a coverage
checklist linking each case to its explanation; add new cases as identified.
Keep the main worked case within 150-250 words, excluding Mermaid and linked
evidence. Give substantial alternatives and exceptions their own short
explanations and diagrams instead of compressing their causes into unexplained
phrases. A problem statement must explain the mistaken path in plain English:
what access the person really holds, what the rejected path would let them
reach, and why that access does not follow from their actual permissions.

Keep operation values, source fields, Microsoft documentation, saved experiments,
test expectations and source-code references in linked technical evidence.
Keep the explanation checkable without requiring the owner to read that detail
to understand the reasoning. Preserve built-in-role remediation: removing the
assignment is an option when individual built-in permissions cannot be edited.

## Selected AdminScope output

Use selected Composition layout B. SCCM_RoleAssignment keeps each source grant's
role, assigned collections and security scopes together. SCCM_AdminScope
represents the acting principal's calculated effective permissions across all
applicable SCCM_AdminUser records, including group-backed records reached through
verified memberships. For an AD User, a personal SCCM administrator record is
not required to combine that user's inherited grants.

Show the contributing administrator records, RoleAssignment nodes and their own
role/scope/collection boundaries in Composition. Keep those supporting
connections informational and non-traversable; do not make one raw grant a
shortcut to a capability that requires several grants. Highlight the actual
source grant or association to change, preserving independent alternatives.

Each SCCM_RoleAssignment has exactly one owning SCCM_AdminUser. Identical
role/collection/scope combinations under different owners remain separate grants;
they may reference shared Role, Collection and SecurityScope nodes. Include the
owner in assignment identity. Multiple calculated AdminScopes can use the same
original group-backed grant as evidence without copying it per inheriting user.
Show each independent grant as its own remediation point.

The selected supporting names/endpoints are SCCM_AdminUser -> SCCM_HasAssignment
-> SCCM_RoleAssignment and SCCM_RoleAssignment -> SCCM_Contains -> SCCM_SecurityRole,
SCCM_Collection or SCCM_SecurityScope. Contains means references a component of
the source grant, not ownership of that object, effective access or a rule for
combining boundaries. All support is informational and non-traversable. Keep
source verification and schema approval distinct from the naming decision.
Use the [HasAssignment](../../docs/edges/SCCM_HasAssignment.md) and
[Contains](../../docs/edges/SCCM_Contains.md) references for definitions and
considered names. Do not silently reuse an existing kind on unapproved endpoints. The
[effective-access edge reference](../../docs/edges/SCCM_HasEffectiveAccess.md)
shows combined group grants and the selected source-grant/result distinction.

For calculated SCCM permission paths, show the acting Windows principal entering
SCCM_AdminScope through SCCM_HasEffectiveAccess, then the action reaching its
qualifying targets. SCCM_AdminUser mappings and assignments remain Composition
evidence, not a required intermediate step for effective access. Every principal
entering a shared scope must qualify for every outgoing capability it exposes.
For the initial SCCM design, share AdminScope only for identical complete
calculated results within the correct hierarchy: actions, targets, execution
rights, timing and material prerequisites. Informational outgoing claims must
also be correct for every entering actor. Different complete results use
separate nodes; sharing only an overlapping subset is deferred. Keep each
actor's sufficient proof paired with that actor even where different source
grants establish an equal result. Sharing AdminScope does not merge independently
owned RoleAssignment nodes. Show removal of one actor's grant separately from
remediation of another actor's surviving route.

Each collector run emits a point-in-time assessment. Calculate each actor's
result from that run's evidence and verify every entry to a shared AdminScope.
Describe failed or incomplete reads as unknown coverage and keep independently
verified routes. Use separate snapshots to illustrate permission changes.
BloodHound reconciliation and historical access are outside collector scope.

There is one selected output layout. Do not document or implement a selectable
Direct/RSoP mode or parallel principal-to-target permission copies. A direct
layout may appear as a rejected alternative or an internal hypothetical size
comparison. Validate the selected graph against independently specified expected
capabilities rather than requiring a second shipped output.

An AdminScope can reach a collection only with complete coverage of every
reachable member; otherwise it reaches only qualifying individual targets.
Retain role-change and execution conditions on the correct route. Native
Windows host-control and separately justified infrastructure paths are outside
this permission-output rule. The main explanation does not require a matching
Cypher block for every picture.

## Worked example and design decisions

SCCM_AssignRoleAndDeploy is selected for complete deployment obtainable through
a permitted existing-role assignment to an identity the actor can use. Its
native prerequisites are Administrative Users Add or Modify with their actual
grant boundaries, not Security Roles Modify. Preserve Add/new-entry and
Modify/existing-record proofs, all recipient-control requirements and complete
code/deployment checks. Sources are AdminScope; destinations follow the verified
device-collection, individual-client and user-targeted User deployment rules.
Do not label a restricted result AssignFullControl or imply a role-definition
edit. Show current delegation grants in Composition; the acquired assignment is
still a proposed action rather than an already-collected grant. The
[edge reference](../../docs/edges/SCCM_AssignRoleAndDeploy.md) records paths,
Composition, alternatives and limits. The selected assignment family also
includes SCCM_AssignRoleAndHijack, SCCM_AssignRoleAndRunScript,
SCCM_AssignRoleAndRunStatusFilter and SCCM_AssignRoleAndRunScriptWithApproval.
Preserve each outcome's target checks and assignment proof. The approval case
is informational and non-traversable even when it points to a collection.
See the [assignment consequences](../../docs/proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution).

When a permitted role edit demonstrably yields unrestricted SCCM administration,
use the selected distinct role-edit summary from current AdminScope to each
verified site: SCCM_ModifyRoleToFullControl. Require actual unrestricted
operations and usable object-scope/collection boundaries; neither a role name
nor a copied full operation list proves that result. Require sufficient
collection and scope boundaries to be already assigned
before it. This summary changes role operations; it does not grant new roles,
collections or scopes to an administrator. An unchanged-assignment refresh may
be needed, but a real assignment expansion requires its own verified grant or
change and permitted boundaries. Keep the distinction between editing a role
definition and changing administrator assignments explicit. The selected
FullControl names are SCCM_HasFullControl for authority already held,
SCCM_AssignFullControl for usable assignment/control routes, and
SCCM_ModifyRoleToFullControl for role-operation changes within already sufficient
assignments. FullControl means unrestricted SCCM administration, not just a
restricted role named Full Administrator.

The approved pairs are:

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_HasFullControl | SCCM_Site |
| SCCM_AdminScope | SCCM_AssignFullControl | SCCM_Site |
| Computer | SCCM_AssignFullControl | SCCM_Site |
| MSSQL_Database | SCCM_AssignFullControl | SCCM_Site |
| SCCM_AdminScope | SCCM_ModifyRoleToFullControl | SCCM_Site |

Do not duplicate direct User/Group/Computer-to-Site RBAC paths. The Computer
assignment route is specifically the existing SMS Provider
route with its own topology assumptions and hierarchy coverage; the database
route reaches only its own associated non-secondary site and retains source
confidence. Current collector/schema strings remain unchanged until separately
approved implementation. The informational definition-control edge is selected as SCCM_ModifyRole and
remains non-traversable.

For SCCM names, prefer actual permission operation words where possible, while
remaining descriptive and concise. Use Modify rather than introducing Edit as
a synonym. A consequence name need not pretend to be one native permission:
AssignFullControl still needs separate Administrative Users Add or
Modify checks; Hijack and RunStatusFilter require their complete execution
conditions, not just similarly named management operations. Keep exact native
operations, boundaries and required steps in the reference and panel. Do not
lengthen names merely to repeat destination kinds or all supporting evidence.

Preserve the required edit,
retaining ordinary HasFullControl for authority already held. Omit individual
role-edit execution edges supported solely by the same broad proof, preserve
complete method evidence, and keep independently sufficient narrow routes.
Informational approval-dependent findings retain their own eligibility. Show
which routes survive broad-grant removal; do not let a summary invent a future
run, satisfied approval or unsupported traversal. The
[selected summary comparison](../../docs/proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing)
contains Composition, alternatives and checks. The named
[HasFullControl](../../docs/edges/SCCM_HasFullControl.md),
[AssignFullControl](../../docs/edges/SCCM_AssignFullControl.md) and
[ModifyRoleToFullControl](../../docs/edges/SCCM_ModifyRoleToFullControl.md)
references record all five endpoint combinations. Code/schema implementation
still requires review.

The selected role-editing consequences are SCCM_ModifyRoleAndDeploy,
SCCM_ModifyRoleAndHijack, SCCM_ModifyRoleAndRunScript and
SCCM_ModifyRoleAndRunStatusFilter. They originate at AdminScope and require a
complete verified obtainable route. Deploy/Hijack group the application,
baseline, package/program and task-sequence families; the panel preserves exact
mechanisms and independent sufficient proofs. Identical initial role-editing
permission does not prove identical target coverage. Hijack requires an
established future operation, RunScript requires satisfied approval rules, and
RunStatusFilter reaches the actual executing site-server Computer. Keep
SCCM_ModifyRole informational, including edits to roles held only by
other administrators. The intermediate post-edit AdminScope layout and earlier
per-workload ModifyRoleTo names are considered alternatives, not selected output.

The separate SCCM_ModifyRoleAndRunScriptWithApproval consequence is selected as
non-traversable information. Require an established permitted role edit that
supplies chosen-code control and execution rights, with another person's approval
the remaining external requirement. The role edit remains necessary; the
ordinary RunScriptWithApproval edge must not imply those rights are already held.
Verify every other actor-controlled prerequisite, preserve each conditional proof,
and do not allow traversal through collection membership. Its own
[edge reference](../../docs/edges/SCCM_ModifyRoleAndRunScriptWithApproval.md)
records endpoints, examples, Composition and alternatives. The four complete
role-editing execution consequences above remain traversable only when fully
verified.

Use the [worked execution example](../../docs/proposals/2026-11-20-sccm-permission-edges.md#worked-example-sccm_deployapplication)
to see the format, and the [permission-edge design](../../docs/proposals/2026-11-20-sccm-permission-edges.md)
for SCCM-specific decisions, research and unresolved choices. Names marked
provisional there remain provisional; copying an example does not approve them.

The design record still needs further cases rewritten into this format. Do not
assume every existing explanation already follows this standard.
