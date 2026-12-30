# MSSQL_HasLogin

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Computer | MSSQL_HasLogin | MSSQL_Login |

The collector associates a resolved computer principal with its SCCM-related SQL login.

## Example and rule

Verify the exact login and principal. The login identity alone does not establish an interactive session or present control of the principal.

## Composition and remediation

```mermaid
flowchart LR
    A["Site server / Computer"] -->|MSSQL_HasLogin| B["Site-server login / MSSQL_Login"]
    S["Site SQL instance / MSSQL_Server"] -->|MSSQL_Contains| B
    B -->|MSSQL_MemberOf| R["sysadmin / MSSQL_ServerRole"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The collector relates the computer SID to the login on the specific instance. SQL role membership explains any onward authority independently. Review the login, its role memberships and the underlying evidence confidence.

**Rejected inference.** A similar account name alone does not establish a login for this principal.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A similar account name alone does not establish a login for this principal."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5311)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
