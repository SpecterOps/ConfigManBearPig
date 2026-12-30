# SCCM_Targets

**Status.** Selected edge for shared verified device lists. The first
comparison covers application deployment. The collector does not emit this edge.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_DeviceTargets | SCCM_Targets | SCCM_ClientDevice |

**Example.** Alice and Bob can each deploy an application with chosen code that
runs as SYSTEM on the same three clients. Each AdminScope has its own verified
`SCCM_DeployApplication` entry to a shared list. `SCCM_Targets` is traversable
from that list to each of the three client devices.

```mermaid
flowchart LR
    S["Alice's SCCM_AdminScope"] -->|SCCM_DeployApplication| T["Application deployment as SYSTEM: 3 devices"]
    T -->|SCCM_Targets| D["Client2: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
```

**Composition.** The edge identifies Client2 as one of the verified devices.
The incoming action carries the proof for Alice's scope and the selected device.
To remove Alice's access, review the SCCM grants and conditions in her path.
[Worked Composition view](../proposals/2026-12-29-shared-sccm-device-action-results.md#composition-for-alice-reaching-client2)

**Alternative.** A direct `SCCM_DeployApplication` edge to each verified device
keeps the scope and device on one edge. Use it when the scopes reach different
device lists, the panel cannot show the chosen actor's proof, or sharing saves
too few edges. Collection membership remains useful in Composition for either
layout. [Design comparison](../proposals/2026-12-29-shared-sccm-device-action-results.md#alternatives-and-why)

**Before drawing the path.** Verify that each incoming scope independently
qualifies for every device on the list, with the same action and conditions.
The list accepts only those verified action edges. It has no path to a device
outside the verified list. [Source node](../nodes/SCCM_DeviceTargets.md)
