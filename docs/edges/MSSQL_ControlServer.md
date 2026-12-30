# MSSQL_ControlServer

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| MSSQL_ServerRole | MSSQL_ControlServer | MSSQL_Server |

The collector contributes the sysadmin role's control relationship for a site SQL instance.

## Example and rule

Review the specific instance, confidence and sysadmin memberships. Another instance on the same host has separate grants.

## Composition and remediation

```mermaid
flowchart LR
    A["sysadmin / MSSQL_ServerRole"] -->|MSSQL_ControlServer| B["Site SQL instance / MSSQL_Server"]
    B -->|MSSQL_Contains| A
    L["Site login / MSSQL_Login"] -->|MSSQL_MemberOf| A
    H["SQL host / Computer"] -->|MSSQL_HostFor| B
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Verify the role belongs to this instance. The login's own membership supplies its path to the role. Review the source membership and any independent sysadmin grants.

**Rejected inference.** A same-named role on another SQL instance does not qualify.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A same-named role on another SQL instance does not qualify."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5225)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
