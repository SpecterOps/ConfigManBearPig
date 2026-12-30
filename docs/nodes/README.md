# Node references

Each page explains what a node represents, why it is useful in BloodHound,
what other graph layouts would lose, and what to check before using the node
in a path. [Edge references](../edges/README.md) explain the individual
relationships. The [collector README](../../README.md#node-reference) lists
the properties the current collector emits.

When a design decision is recorded, its page links to the decision. Other
alternatives explain why the current model uses a separate node or a native
BloodHound kind. The diagrams show which relationships matter for an example.
Solid arrows are traversable in the stated design, dotted arrows show supporting
information, green marks a selected path, and blue marks a grant to review.

## Current collector output

| Area | Node references |
|---|---|
| Active Directory | [Computer](Computer.md), [Container](Container.md), [Group](Group.md), [User](User.md) |
| SCCM | [SCCM_AdminUser](SCCM_AdminUser.md), [SCCM_ClientDevice](SCCM_ClientDevice.md), [SCCM_Collection](SCCM_Collection.md), [SCCM_SecurityRole](SCCM_SecurityRole.md), [SCCM_Site](SCCM_Site.md) |
| SQL Server | [MSSQL_Database](MSSQL_Database.md), [MSSQL_DatabaseRole](MSSQL_DatabaseRole.md), [MSSQL_DatabaseUser](MSSQL_DatabaseUser.md), [MSSQL_Login](MSSQL_Login.md), [MSSQL_Server](MSSQL_Server.md), [MSSQL_ServerRole](MSSQL_ServerRole.md) |

[Base](Base.md) is also used on native AD nodes and for some incomplete
endpoints. [SCCM](SCCM.md) and [MSSQL](MSSQL.md) are broad grouping labels
attached to concrete nodes such as `SCCM_Site` and `MSSQL_Server`.
[MSSQL_ApplicationRole](MSSQL_ApplicationRole.md) is declared in the bundled SQL
schema for other producers. This collector supplies no application role nodes.

## Selected permission design

| Node | What it represents |
|---|---|
| [SCCM_AdminScope](SCCM_AdminScope.md) | What a verified Windows principal can do after combining the SCCM grants that apply to it. |
| [SCCM_DeviceTargets](SCCM_DeviceTargets.md) | A separate list of verified devices for scopes that can take the same action on exactly those devices. |
| [SCCM_RoleAssignment](SCCM_RoleAssignment.md) | One source grant, owned by one SCCM administrator record. |
| [SCCM_SecurityScope](SCCM_SecurityScope.md) | The SCCM object boundary named in an assignment. |

## Options under review

| Node | What the option would add |
|---|---|
| [SCCM_DeviceCollection](SCCM_DeviceCollection.md) | An explicit kind for a verified device collection. |
| [SCCM_UserCollection](SCCM_UserCollection.md) | An explicit kind for a verified user collection. |
