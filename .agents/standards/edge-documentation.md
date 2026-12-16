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
from a display does not remove the underlying access. Use SCCM_IsAssigned for
SCCM role/collection assignments, retaining the actual endpoint kinds; MemberOf
is the separate AD group-membership kind. MemberOfLocalGroup records native
local-group membership. Use the exact native or SCCM kind for the fact being
shown; never substitute one for another.
Put unmodeled supporting facts in a plainly named list below the graph rather
than an unexplained evidence-panel box that could be mistaken for a new node
kind or a promised interface feature.

Group the support for each independent sufficient route. For a route combining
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

For calculated SCCM permission paths, show the acting Windows principal entering
SCCM_AdminScope through SCCM_HasEffectiveAccess, then the action reaching its
qualifying targets. SCCM_AdminUser mappings and assignments remain Composition
evidence, not a required intermediate step for effective access. Every principal
entering a shared scope must qualify for every outgoing capability it exposes.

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

Use the [worked execution example](../../docs/proposals/2026-11-20-sccm-permission-edges.md#worked-example-sccm_deployapplication)
to see the format, and the [permission-edge design](../../docs/proposals/2026-11-20-sccm-permission-edges.md)
for SCCM-specific decisions, research and unresolved choices. Names marked
provisional there remain provisional; copying an example does not approve them.

The design record still needs further cases rewritten into this format. Do not
assume every existing explanation already follows this standard.
