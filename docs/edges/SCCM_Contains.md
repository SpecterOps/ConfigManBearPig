# SCCM_Contains

Status: selected informational assignment relationships, pending implementation.
The current collector uses this name for site relationships that will move to
[SCCM_Controls](SCCM_Controls.md). Source grouping, identity fields and the
final schema need verification.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_RoleAssignment | SCCM_Contains | SCCM_SecurityRole |
| SCCM_RoleAssignment | SCCM_Contains | SCCM_Collection |
| SCCM_RoleAssignment | SCCM_Contains | SCCM_SecurityScope |

The selected assignment references are informational and non-traversable.
Each identifies a component of a source grant.

## Example and rule

- Alice has an SCCM administrator record with an Application Author grant.
- The grant names the Application Author SCCM role, Servers device collection
  and Production Apps security scope. Application Author is not an AD group.
- Bob has a separate grant with identical components. Both assignments can
  reference the same role, collection and scope nodes.

**Rule:** connect each assignment to its own verified components using
SCCM_Contains. The destination type identifies whether the component is its
role, an assigned collection or an assigned security scope. The assignment
preserves their pairing; the permission calculation determines their meaning.

Do not interpret several Contains edges as either a universal intersection or
a universal union. Follow SCCM's verified rules for the particular operation
and object. A missing component read is incomplete evidence, not proof of
unrestricted authority. Keep explicit source boundaries, including special
All boundaries, when verified.

Removing Alice's assignment does not delete Servers, Production Apps or the
shared role. Removing one association does not necessarily eliminate access:
other assignments, scopes or execution routes may remain. Neither authoring
grant alone proves chosen-code execution. These illustrative examples explain
the selected model; the collector does not yet emit these edges.

## Proposed paths, Composition and remediation

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. "SCCM_HasAssignment" .-> G["Author grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Application Author: SCCM_SecurityRole"]
    G -. "SCCM_Contains" .-> C["Servers: SCCM_Collection"]
    G -. "SCCM_Contains" .-> S["Production Apps: SCCM_SecurityScope"]
    linkStyle 0,2,3 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Dotted arrows are informational and non-traversable.
- Blue highlights grant associations to review for remediation.
- Red marks rejected connections in the alternatives below.

The role destination identifies which role the grant assigns. Collection and
scope destinations preserve the grant's assigned boundaries. They are references
to those objects, not object membership or newly granted operations.

Change the actual grant or association in SCCM; check alternate grants and
remaining applicable scopes before claiming access is gone. A shared editable
role-definition change can affect several grants. For complete action
Composition, see [effective access](SCCM_HasEffectiveAccess.md#composition-and-remediation).

## Considered alternative: SCCM_HasRole

```mermaid
flowchart LR
    G["SCCM_RoleAssignment"] -. "SCCM_HasRole: considered, not selected" .-> R["SCCM_SecurityRole"]
```

This is a valid role reference, but needs additional names for the other two
component types. Contains gives the whole bundle one consistent relationship.

## Considered alternative: SCCM_AppliesTo

```mermaid
flowchart LR
    G["SCCM_RoleAssignment"] -. "SCCM_AppliesTo: considered, not selected" .-> C["SCCM_Collection"]
    G -. "SCCM_AppliesTo: considered, not selected" .-> S["SCCM_SecurityScope"]
```

AppliesTo describes relevance to boundaries, but does not describe the role
component naturally. Contains consistently describes all three references.

## Considered alternative: SCCM_IsLimitedTo

```mermaid
flowchart LR
    G["SCCM_RoleAssignment"] -. "SCCM_IsLimitedTo: considered, not selected" .-> C["SCCM_Collection"]
    G -. "SCCM_IsLimitedTo: considered, not selected" .-> S["SCCM_SecurityScope"]
```

IsLimitedTo emphasizes restriction but can imply that every listed limit must
match simultaneously. Contains leaves permission evaluation to the explicit
calculation and describes the role component as well.

## Rejected alternative: traversable component membership

```mermaid
flowchart LR
    G["Author grant: SCCM_RoleAssignment"] -->|"SCCM_Contains: rejected traversal"| C["Servers: SCCM_Collection"]
    C -->|"Member path"| D["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

The authoring assignment alone does not establish execution. Traversing its
collection reference could wrongly expose member paths reserved for complete
calculated actions. Keep Contains informational for every destination type.

## Before drawing the path

- Verify the component belongs to this particular source grant.
- Preserve all verified assigned collections and scopes without inventing
  combinations between separately grouped source records.
- Distinguish incomplete component reads from explicit unrestricted boundaries.
- Evaluate operations and boundaries using the verified SCCM rules.
- Check alternative assignments and object-scope associations before remediation.

## Coverage and evidence

| Case | Explanation |
|---|---|
| Role reference | [Composition](#proposed-paths-composition-and-remediation) |
| Assigned collection reference | [Composition](#proposed-paths-composition-and-remediation) |
| Assigned security-scope reference | [Composition](#proposed-paths-composition-and-remediation) |
| Shared components with independent owners | [Ownership example](SCCM_HasEffectiveAccess.md#assignment-ownership) |
| Separate role name | [HasRole alternative](#considered-alternative-sccm_hasrole) |
| Separate boundary names | [AppliesTo](#considered-alternative-sccm_appliesto) and [IsLimitedTo](#considered-alternative-sccm_islimitedto) alternatives |
| Unsupported member traversal | [Rejected traversal](#rejected-alternative-traversable-component-membership) |

The [selected design](../proposals/2026-12-08-permission-edge-review.md#selected-supporting-relationships)
records the naming decision. SCCM scope behavior and research sources remain in
the [permission proposal](../proposals/2026-11-20-sccm-permission-edges.md).
Before implementation, check multiple assigned boundaries, special scopes,
shared components, incomplete reads, one-association removal and actual
Composition rendering. No live test was run for this documentation change.
