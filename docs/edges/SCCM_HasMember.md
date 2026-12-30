# SCCM_HasMember

The current collector and the selected permission design both treat this edge
as informational and non-traversable for every destination listed below.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_Collection | SCCM_HasMember | SCCM_ClientDevice |
| SCCM_Collection | SCCM_HasMember | User |
| SCCM_Collection | SCCM_HasMember | Group |

Records membership read from SMS_FullCollectionMembership. Resource IDs are matched within the source site. The client-device lookup takes precedence.

The three destination types in the table cover separate collection types.
Device collections contain devices. User collections contain users or user
groups. In the proposed design, use the collection and resource types to check
which endpoint is valid before drawing a membership link.
[Microsoft's collection guide](https://learn.microsoft.com/en-us/configmgr/core/clients/manage/collections/create-collections) ·
[Microsoft's membership resource types](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/collections/sms_fullcollectionmembership-server-wmi-class#resourcetype)

## Example and rule

Unknown and unresolved resources can make coverage incomplete. Never turn an
unresolved device into a plain Computer member. Reaching a collection through
`SCCM_Controls` or a collection-level action ends that path at the collection.
Show the observed members in Composition. Reach a member device through a
verified direct action or the separate `SCCM_DeviceTargets` list. A member user
requires a separately verified action to that user.
[Selected shared target layout](../proposals/2026-11-20-sccm-permission-edges.md#shared-device-targets)

## Composition and remediation

```mermaid
flowchart LR
    A["Servers / SCCM_Collection"] -. "SCCM_HasMember" .-> B["Client1 / SCCM_ClientDevice"]
    B -->|SCCM_SameHostAs| C["Client1 / Computer"]
```

- Solid arrows are traversable in the current model. Green highlights the
  relationship under review when it is traversable.
- Dotted arrows are informational, including proposed assignment evidence.
- Blue identifies a grant association to review when shown.
- Red marks rejected connections.

**Supporting evidence and remediation.** The observed membership identifies the
collection, resource ID and source site. Host correlation is separate and
optional. Review the actual action grant and the membership evidence used to
explain the target's eligibility.

**Rejected inference.** A discovery-only Computer cannot substitute for an unresolved SCCM client member.

```mermaid
flowchart LR
    N["Rejected inference (annotation)<br/>A discovery-only Computer cannot substitute for an unresolved SCCM client member."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

## Verification

Inspect the edge's endpoints, collection source and any assumption in the
same collector snapshot. Review the source relationship before changing
permissions or configuration. The [collector transform](../../src/openhound_sccm/transforms.py#L4608)
and [current traversal list](../../src/openhound_sccm/kinds/edges.py)
record how this edge is produced and used.
