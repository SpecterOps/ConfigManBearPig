# SCCM_HasPrimaryUser

Traversable in the current collector and retained as traversable in the selected
permission-edge design.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_ClientDevice | SCCM_HasPrimaryUser | User |

Reports the collected primary user, derived from SCCM's user-device affinity. Affinity may reflect assignment or usage.

## Example and rule

The relationship can survive after the user signs out or stops using the device. Retain the association as evidence. Its value alone establishes neither recent activity nor a session.

The current collector emits this edge only when the collected name resolves to a SID.
With enough control of Client1, access to credentials or usable session material
becomes possible when Alice signs in. Device affinity supports the possibility that Alice will use the device again.
The selected graph represents that potential path. It does not record successful
credential recovery. Direct SCCM execution targeting Alice has its own
[user activity and execution checks](../proposals/2026-12-08-permission-edge-review.md#activity-timestamps-and-user-execution).

## Composition and remediation

```mermaid
flowchart LR
    X["Actor / User"] -->|SCCM_HasEffectiveAccess| E["SCCM_AdminScope"]
    E -->|SCCM_DeployApplication| A["Client1 / SCCM_ClientDevice"]
    A["Client1 / SCCM_ClientDevice"] -->|SCCM_HasPrimaryUser| B["Alice / User"]
    C["PS1 / SCCM_Site"] -->|SCCM_HasClient| A
    A -->|SCCM_SameHostAs| H["Client1 / Computer"]
    linkStyle 0,1,2 stroke:#237a3b,stroke-width:3px
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

The illustrated deployment route assumes proven SYSTEM execution on Client1
and sufficient host control for credential or session access when Alice signs
in. A limited execution context requires separate proof. Review the actual
source of host control and the exposure of user sessions on that host.

**Supporting evidence and remediation.** The selected edge uses the primary-user name from the client record and a resolved SID. Site and host links give context. Affinity is the supporting property and can exist without a logon. Review the affinity assignment independently from actual user activity.

**Rejected inference.** A primary-user association supplies no current session or complete user-execution route.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A primary-user association supplies no current session or complete user-execution route."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4783)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
