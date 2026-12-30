# SCCM_HasAssignment

Status: selected design; unimplemented. Source grouping, identity fields and
final schema need verification. This document does not authorize code changes.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminUser | SCCM_HasAssignment | SCCM_RoleAssignment |

Informational and non-traversable. Identifies which SCCM administrator record
owns a particular source grant. Each assignment has exactly one such owner.

In the new design, this edge and the assignment's
[SCCM_Contains links](SCCM_Contains.md) replace the current `SCCM_IsAssigned`
edges from the administrator record directly to roles and collections.

## Example and rule

- Alice and Bob each have their own SCCM_AdminUser record.
- Both hold the Application Author role over the Servers device collection and
  Production Apps security scope. The role is an SCCM role, not an AD group.
- Their role, collection and scope references match, but the grants can be
  removed independently. Neither authoring grant alone proves deployment or
  chosen-code execution on Client1 or Client2.

**Rule:** create separate RoleAssignment nodes for Alice's and Bob's source
grants. Connect each owner with SCCM_HasAssignment. Keep the owner in assignment
identity; matching component sets across owners must not merge the grants.

If the owner instead represents an AD group, users inheriting its grant may
reference that one original grant as evidence for calculated access. Do not
create a new source grant per member or transfer ownership to that member.

Removing Alice's grant leaves Bob's grant intact. Changing a shared role
definition can have broader effects and is a different remediation. References
to Role, Collection and SecurityScope nodes may be shared without sharing the
assignment. These are illustrative graph examples, not lab observations of the
selected output. Exact native source fields still require verification.

## Proposed paths, Composition and remediation

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. "SCCM_HasAssignment" .-> GA["Alice's grant: SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. "SCCM_HasAssignment" .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. "SCCM_Contains" .-> R["Application Author: SCCM_SecurityRole"]
    GB -. "SCCM_Contains" .-> R
    GA -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    GB -. "SCCM_Contains" .-> C
    GA -. "SCCM_Contains" .-> S["Production Apps: SCCM_SecurityScope"]
    GB -. "SCCM_Contains" .-> S
    linkStyle 0,4,6 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Dotted arrows are informational and non-traversable.
- Blue highlights Alice's grant associations to review for remediation.
- Red in rejected diagrams marks an invalid proposed connection.

This is supporting Composition, not an execution path. Remove or restrict the
actual Alice grant in SCCM to change that grant; removing a displayed line alone
does not change access. Check other grants and retained execution routes.
For complete action Composition, see the
[effective-access reference](SCCM_HasEffectiveAccess.md#composition-and-remediation).

## Rejected alternative: share one assignment across owners

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. "SCCM_HasAssignment: rejected shared ownership" .-> G["Merged SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. "SCCM_HasAssignment: rejected shared ownership" .-> G
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:2px
```

This obscures independently removable grants. A reusable permission template
could be shared if separate ownership records were preserved elsewhere; that
is not the meaning selected for SCCM_RoleAssignment.

## Rejected alternative: traverse the assignment as execution authority

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -->|"SCCM_HasAssignment: rejected traversal"| G["Author grant: SCCM_RoleAssignment"]
    G -->|"Execution: unsupported"| C["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#c62828,color:#c62828,stroke-width:2px
```

Alice's authoring grant does not establish the complete execution action.
Calculated AdminScope actions require all permissions and execution conditions;
making this support traversable would bypass those checks.

## Before drawing the path

- Verify the owning SCCM administrator record and the actual grouped grant.
- Preserve distinct source grants; do not invent a native assignment identifier.
- Keep grants under different owners separate even when all components match.
- Reuse one group-owned source grant as evidence for inheriting users.
- Distinguish incomplete source reads from confirmed grant removal.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Independent identical grants | [Example](#example-and-rule) and [Composition](#proposed-paths-composition-and-remediation) |
| Group-owned grant reused as evidence | [Effective-access group case](SCCM_HasEffectiveAccess.md#case-a-group-independently-supplies-the-complete-capability) |
| Merge owners | [Rejected sharing](#rejected-alternative-share-one-assignment-across-owners) |
| Treat support as execution | [Rejected traversal](#rejected-alternative-traverse-the-assignment-as-execution-authority) |

The [selected design](../proposals/2026-12-08-permission-edge-review.md#selected-supporting-relationships)
records the naming decision. Before implementation, verify two owners with
matching grants, one grant's removal, inherited group grants, incomplete reads,
stable source identity and actual Composition rendering. No live test was run
for this documentation change.
