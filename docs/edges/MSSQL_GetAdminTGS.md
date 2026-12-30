# MSSQL_GetAdminTGS

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| User | MSSQL_GetAdminTGS | MSSQL_Server |
| Computer | MSSQL_GetAdminTGS | MSSQL_Server |

The collector contributes the service-account-to-instance route for modeled access involving administrative SQL logins.

## Example and rule

Verify the principal and associated instance and review provenance. Keep this summary distinct from an observed ticket or login.

## Composition and remediation

```mermaid
flowchart LR
    A["SQL service account / User"] -->|MSSQL_GetAdminTGS| B["Site SQL instance / MSSQL_Server"]
    A -. "MSSQL_ServiceAccountFor" .-> B
    B -->|MSSQL_Contains| L["Site login / MSSQL_Login"]
    L -->|MSSQL_MemberOf| R["sysadmin / MSSQL_ServerRole"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The illustrated SPN route uses a qualifying same-instance sysadmin login. Show every relevant observed or inferred login with its own provenance. Site-configuration evidence can support a separate route under the collector's rules. Review the service identity and administrative login grants.

**Rejected inference.** An administrative login on a separate instance does not support the SPN-derived route.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An administrative login on a separate instance does not support the SPN-derived route."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5346)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
