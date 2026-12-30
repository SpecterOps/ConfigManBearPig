# MSSQL_CoerceAndRelayToMSSQL

This reference describes the collector's current output. The current edge kind
is traversable.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| Group | MSSQL_CoerceAndRelayToMSSQL | MSSQL_Login |

Models risk from a domain Authenticated Users group to the affected SCCM SQL login. The collector correlates the victim, login, SQL instance and EPA evidence.

## Example and rule

Explicitly distinguish measured EPA from unknown EPA and honor the possible-edge setting. This edge alone does not prove a relay succeeded.

## Composition and remediation

```mermaid
flowchart LR
    A["Authenticated Users / Group"] -->|MSSQL_CoerceAndRelayToMSSQL| B["Site-server login / MSSQL_Login"]
    V["Site server / Computer"] -->|MSSQL_HasLogin| B
    B -->|MSSQL_MemberOf| R["sysadmin / MSSQL_ServerRole"]
    R -->|MSSQL_ControlServer| S["Site SQL instance / MSSQL_Server"]
    H["SQL host / Computer"] -->|MSSQL_HostFor| S
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** Keep the victim and SQL target pair, exact instance, EPA result, NTLM evidence and assumed basis together. Another instance on the same host can have a different EPA setting. Review the affected instance and login, then address the measured or assumed exposure.

**Rejected inference.** An instance with enforcing EPA does not support this exposure.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>An instance with enforcing EPA does not support this exposure."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L5573)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
