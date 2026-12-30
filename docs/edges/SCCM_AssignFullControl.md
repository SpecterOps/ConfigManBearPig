# SCCM_AssignFullControl

Status: selected design name and three source/destination combinations;
unimplemented. Current infrastructure routes use SCCM_AssignAllPermissions.
This reference preserves their evidence and assumptions and adds the selected
RBAC source. It does not authorize implementation or schema changes.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_AssignFullControl | SCCM_Site |
| Computer | SCCM_AssignFullControl | SCCM_Site |
| MSSQL_Database | SCCM_AssignFullControl | SCCM_Site |

Traversable authority to assign unrestricted SCCM administration through a
usable route, including required role, collection and scope assignments.
Assign is a combined action name, not a native permission called Assign Full Control.

A complete deployment route obtained by changing administrator assignments uses
[SCCM_AssignRoleAndDeploy](SCCM_AssignRoleAndDeploy.md). It requires a permitted
existing-role assignment and usable recipient; it does not imply a role-definition
edit, already-held deployment rights or unrestricted site authority. Keep each
route's actual prerequisite and complete boundaries explicit.

## Example and rule

- Alice holds a custom Security Delegator role over the required All object
  scope, All Systems and All Users and User Groups boundaries. The role is an
  SCCM role, not an AD group.
- Assume its actual Administrative Users Modify authority and grant boundaries
  establish a permitted unrestricted assignment change to Alice's existing
  administrator record. No role-definition change is required.
- Bob can read broadly but has no independently sufficient granting operation.
  Read alone does not establish this assignment capability.

**Rule:** Alice's current AdminScope reaches the site through SCCM_AssignFullControl.
Record the recipient and how Alice can use that identity's authority. Granting
only to an unrelated account does not automatically provide her a site-control path.

Administrative Users Add is a separate native route: the Windows identity must
already exist and the new SCCM entry must be usable by Alice. Add does not
overwrite her existing entry or create an AD identity. Modify needs an existing
usable record. Keep both complete proofs distinct in the panel. These identities
and the exact unrestricted case are illustrative; verify native roots, scope
and permitted grant contents rather than inferring from names.

## RBAC paths and Composition

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Current SCCM_AdminScope"]
    S -->|SCCM_AssignFullControl| SITE["PS1: SCCM_Site"]
    A -->|SCCM_IsMappedTo| AU["Alice's existing SCCM_AdminUser; usable recipient"]
    AU -. "SCCM_HasAssignment" .-> G["Source delegation grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Security Delegator: SCCM_SecurityRole"]
    G -. "SCCM_Contains" .-> SYS["All Systems: SCCM_Collection"]
    G -. "SCCM_Contains" .-> USERS["All Users and User Groups: SCCM_Collection"]
    G -. "SCCM_Contains" .-> SC["All: SCCM_SecurityScope"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,5,6,7 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight the selected attack route.
- Dotted arrows retain informational source grant boundaries.
- Blue identifies granting associations to review for remediation.
- Red in rejected diagrams marks unsupported access.

Unmodeled facts: exact Add/Modify operations, permitted assignment contents,
existing Windows identity/record and its actor control, plus source completeness.
Future assignments are not drawn as already-existing grants. The collector does
not perform the assignment. Remove or restrict the actual delegation grant or
necessary recipient-control route, checking independent alternatives afterward.

## Case: an SMS Provider Computer

```mermaid
flowchart LR
    A["Alice: User"] -->|AdminTo| P["SMS Provider host: Computer"]
    P -->|SCCM_AssignFullControl| SITE["Eligible site in its hierarchy: SCCM_Site"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Assume the upstream native AdminTo control path is independently verified. It
does not mean every computer user controls the host; its detailed proof belongs
to that native relationship. Retain the actual Provider host, site-system role
evidence and hierarchy association. These metadata facts do not introduce new
node/edge kinds.

The existing collector models Provider topology to eligible non-secondary sites
in the same hierarchy. This is explicitly assumption-based. The rename must not
promote it to newly verified exploitation or change its confidence/flag treatment.
Do not extend it to arbitrary computers, unrelated hierarchies or secondary sites.
Another SCCM server role alone does not establish this Provider route.

Remediation addresses the actual host-control path and sensitive Provider access.
Removing an ordinary SCCM RBAC grant may leave this independent route intact.

## Case: an SCCM site MSSQL_Database

```mermaid
flowchart LR
    U["Verified user: MSSQL_DatabaseUser"] -->|MSSQL_MemberOf| R["db_owner: MSSQL_DatabaseRole"]
    R -->|MSSQL_ControlDB| D["CM_PS1: MSSQL_Database"]
    D -->|SCCM_AssignFullControl| SITE["PS1: SCCM_Site"]
    linkStyle 1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 0 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

This illustrative Composition assumes the native SQL membership/control path
is verified. MSSQL relationships retain their owning meanings; ordinary SQL read
is not database control. Blue identifies upstream membership to review. Database
identity, SCCM association, owning site and source confidence remain supporting
evidence.

The database reaches its own associated non-secondary site. CM_PS1 does not gain
CAS coverage merely from a shared hierarchy. Exclude arbitrary and secondary-site
databases. The current route inherits the database's confirmed/assumed confidence;
a name-only inference must not become verified control through this rename.

Remediation addresses the SQL-control path and database integrity. An independent
Provider route or RBAC grant can survive.

## Rejected alternative: use broad Read to widen a restricted grant

```mermaid
flowchart LR
    S["SCCM_AdminScope; narrow Add/Modify plus broad Read"] -->|"SCCM_AssignFullControl: rejected unrestricted claim"| SITE["SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

Use the granting operation's own collection and scope boundaries. Whether
multiple assignments carrying the granting operation can jointly support an
unrestricted grant remains a technical verification item; do not merge unrelated
boundaries or treat separate broad Read as proof.

## Rejected alternative: claim assigned authority is already held

```mermaid
flowchart LR
    S["Current SCCM_AdminScope; grant still required"] -->|"SCCM_HasFullControl: rejected current-rights claim"| SITE["SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

Retain independently established [SCCM_HasFullControl](SCCM_HasFullControl.md)
with its own proof. A role-operation change completing authority within existing
sufficient boundaries instead uses
[SCCM_ModifyRoleToFullControl](SCCM_ModifyRoleToFullControl.md).

## Rejected alternative: give a site database every site's path

```mermaid
flowchart LR
    D["CM_PS1: MSSQL_Database"] -->|"SCCM_AssignFullControl: rejected cross-site widening"| CAS["CAS: SCCM_Site"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:2px
```

Preserve the different Provider and database coverage rules. Hierarchy
association alone cannot widen a database's independently established authority.

## Before drawing the path

- Identify the source route and retain its identity/confidence evidence.
- For RBAC, verify native Add/Modify, grant boundaries and a usable recipient.
- For Add-only, verify an existing Windows identity and a new SCCM entry.
- For Modify, verify the existing record and the actor's ability to use its rights.
- Verify exact unrestricted roots, All object scope and complete granted operations.
- For Provider control, retain host role/hierarchy evidence and assumptions.
- For databases, verify SCCM ownership and the associated non-secondary site.
- Preserve independent proofs and report incomplete reads in each snapshot.

## Coverage and evidence

| Case | Explanation |
|---|---|
| RBAC Add/Modify and usable recipient | [Example](#example-and-rule) and [Composition](#rbac-paths-and-composition) |
| SMS Provider host | [Computer case](#case-an-sms-provider-computer) |
| Site database | [Database case](#case-an-sccm-site-mssql_database) |
| Broad Read plus restricted grant | [Rejected widening](#rejected-alternative-use-broad-read-to-widen-a-restricted-grant) |
| Obtaining versus holding authority | [Rejected state claim](#rejected-alternative-claim-assigned-authority-is-already-held) |
| Database crossing sites | [Rejected database widening](#rejected-alternative-give-a-site-database-every-sites-path) |

The [native grant tests](../research/sccm-execution-permissions.md#what-could-grant-access)
support Add/Modify and boundary distinctions. Existing infrastructure behavior is
in the [Provider/database transforms](../../src/openhound_sccm/transforms.py) and
[fixture coverage](../../src/openhound_sccm/integration/fixtures/edges.py).
This rename preserves those routes; it is not new lab evidence. Resolve exact
root IDs, split-grant cases, source failures and actual traversal before implementation.

